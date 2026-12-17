"""The certificate check of section 2 and the revocation rules of sections 2 and 10, on the test kit's mock PKI."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from sbref import params
from sbref.conformance.context import load_holdings
from sbref.pki import (
    CrlStore,
    Demands,
    PolicyLevel,
    Revocation,
    anchors_for_participant,
    at_least,
    check,
    kept_despite_revocation,
    name_matches,
    participant_ids,
    state_of_authority,
)
from sbref.state import Profile

from conftest import VECTORS

NOW = 1793628000  # 2026-11-02T14:00:00Z, the test world's time
WORLD = json.loads((VECTORS / "fixtures" / "world.json").read_text(encoding="utf-8"))["pki"]
INDEX = json.loads((VECTORS / "pki" / "pki.json").read_text(encoding="utf-8"))
PROFILE = Profile(WORLD["message_signing_eku"], tuple(WORLD["levels"].items()))
STATE_A_CA = "CN=TEST-ONLY State A Issuing CA,O=State A TEST,C=XA"
STATE_B_CA = "CN=TEST-ONLY State B Issuing CA,O=State B TEST,C=XB"
OWN_POLICY = "1.3.6.1.4.1.32473.1.1"
ENTRIES = {
    e["name"]: e for e in [WORLD["root"], *WORLD["extra_roots"], *WORLD["cas"], *WORLD["extra_cas"], *WORLD["leaves"]]
}
ROOT_NAME = "CN=TEST-ONLY State Bridge Root CA,O=State Bridge TEST,C=XX"


def ts(text: str) -> int:
    """Seconds since 1970 for an ISO time written with a trailing Z."""
    return int(datetime.fromisoformat(text.replace("Z", "+00:00")).replace(tzinfo=timezone.utc).timestamp())


def cert_pem(name: str) -> x509.Certificate:
    """A certificate of the kit by name."""
    path = VECTORS / "pki" / f"TEST-ONLY-{name}.cert.pem"
    return x509.load_pem_x509_certificate(path.read_bytes())


def der(name: str) -> bytes:
    """The DER of a certificate of the kit."""
    return cert_pem(name).public_bytes(serialization.Encoding.DER)


def crl_der(name: str) -> bytes:
    """The DER of a CRL of the kit, by the name pki.json gives it."""
    entry = next(c for c in INDEX["crls"] if c["name"] == name)
    path = VECTORS / "pki" / entry["file"]
    return x509.load_pem_x509_crl(path.read_bytes()).public_bytes(serialization.Encoding.DER)


def store(*names: str) -> CrlStore:
    """A CRL store holding the named CRLs."""
    return CrlStore(crl_der(n) for n in names)


def x5c_of(identity: str) -> list[bytes]:
    """An identity's chain as a sender sends it: its certificate, then its issuer's, no root."""
    return [der(identity), der(ENTRIES[identity]["issuer"])]


def root_of(identity: str) -> str:
    """The root above an identity's issuer."""
    name = ENTRIES[identity]["issuer"]
    while "issuer" in ENTRIES[name]:
        name = ENTRIES[name]["issuer"]
    return name


def demands_for(identity: str, **overrides: object) -> Demands:
    """What a caller asks of an identity's signature: its own ID, the root above its issuer, nothing more."""
    base = Demands(issuer=ENTRIES[identity]["participant"], anchors=(der(root_of(identity)),))
    return replace(base, **overrides)


def run(identity: str, crls: CrlStore | None = None, now: int = NOW, x5c: list[bytes] | None = None, **ask: object):
    """The certificate check of an identity, on its own chain unless one is given."""
    held = crls if crls is not None else store("root-ca", "state-a-ca")
    return check(x5c if x5c is not None else x5c_of(identity), demands_for(identity, **ask), held, PROFILE, now)


# Path and names


def test_good_client() -> None:
    result = run("client-v")
    assert result.ok and not result.failures
    assert len(result.path) == 3
    assert result.level == "MediumDevice"
    assert [(c.issuer, c.number) for c in result.crls] == [(STATE_A_CA, 118), (ROOT_NAME, 3)]
    assert result.not_after == ts("2026-12-30T00:00:00Z")
    assert result.not_before == ts("2026-10-01T00:00:00Z")
    assert result.signer_revocation is None and result.revocations == ()


def test_root_and_extras_in_x5c() -> None:
    assert run("client-v", x5c=[*x5c_of("client-v"), der("root-ca")]).ok
    assert run("client-v", x5c=[der("client-v"), der("state-b-ca"), der("state-a-ca")]).ok


def test_wrong_anchor() -> None:
    wrong = demands_for("client-v", anchors=(der("mock-xa-root"),))
    result = check(x5c_of("client-v"), wrong, store("root-ca", "state-a-ca"), PROFILE, NOW)
    assert "path" in result.failures and result.path == ()
    with_root = check([*x5c_of("client-v"), der("root-ca")], wrong, store("root-ca", "state-a-ca"), PROFILE, NOW)
    assert "path" in with_root.failures


def test_unparsable_and_empty_x5c_are_path_failures() -> None:
    assert run("client-v", x5c=[]).failures == {"path"}
    assert run("client-v", x5c=[b"not a certificate"]).failures == {"path"}


def test_misissued_under_another_state() -> None:
    held = store("mock-xa-root", "mock-xa-ca", "mock-xb-root", "mock-xb-ca")
    anchors = (der("mock-xa-root"),)
    bad = run("client-v-xa-misissued", held, anchors=anchors)
    assert "path" in bad.failures
    good = run("client-v-xa", held, anchors=anchors)
    assert good.ok, good.failures


def test_ca_named() -> None:
    assert run("client-v", cas=(STATE_A_CA,)).ok
    assert "ca" in run("client-v", cas=(STATE_B_CA,)).failures
    forged = run("authority-a-forged", store("root-ca", "state-b-ca"), cas=(STATE_A_CA,))
    assert "ca" in forged.failures


def test_name_matches_as_parsed() -> None:
    name = cert_pem("state-a-ca").subject
    assert name_matches(name, STATE_A_CA)
    assert name_matches(name, "cn=test-only STATE a issuing ca, o=state a test, c=xa")
    assert name_matches(name, "CN=TEST-ONLY  State A Issuing CA,O=State A TEST,C=XA")
    assert not name_matches(name, "C=XA,O=State A TEST,CN=TEST-ONLY State A Issuing CA")
    assert not name_matches(name, "CN=TEST-ONLY State A Issuing CA,O=State A TEST,C=XB")
    assert not name_matches(name, "not a name")


def test_issuer_must_be_the_one_id() -> None:
    assert "participant-id" in run("client-v", issuer="urn:sb:test:client-w").failures
    two = run("client-v-two-ids")
    assert "participant-id" in two.failures
    assert participant_ids(cert_pem("client-v-two-ids")) == ("urn:sb:test:client-v", "urn:sb:test:client-u")
    assert participant_ids(cert_pem("client-v")) == ("urn:sb:test:client-v",)


# Dates


def test_expired() -> None:
    assert "dates" in run("client-v-expired").failures


def test_leeway_on_not_after() -> None:
    last = ts("2026-12-30T00:00:00Z")
    assert "dates" not in run("client-v", now=last + params.CLOCK_WINDOW_S).failures
    assert "dates" in run("client-v", now=last + params.CLOCK_WINDOW_S + 1).failures


def test_leeway_on_not_before() -> None:
    first = ts("2026-11-01T00:00:00Z")
    assert "dates" not in run("client-v-renewed", now=first - params.CLOCK_WINDOW_S).failures
    assert "dates" in run("client-v-renewed", now=first - params.CLOCK_WINDOW_S - 1).failures


# Key and usage


def test_p521_key() -> None:
    assert "key" in run("client-v-p521").failures


def test_sha512_signature() -> None:
    assert "algorithm" in run("client-v-sha512").failures


GENERATED_ID = "urn:sb:test:generated-client"
LONG_AGO = datetime(2026, 1, 1, tzinfo=timezone.utc)
LONG_AFTER = datetime(2027, 12, 31, tzinfo=timezone.utc)


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _issue(subject: str, key, issuer: str, issuer_key, sign_with, *, ca: bool) -> x509.Certificate:
    """A certificate for a public key, signed by an issuer key with the given hash (None for Ed25519)."""
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(_name(issuer))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(LONG_AGO)
        .not_valid_after(LONG_AFTER)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if ca:
        builder = builder.add_extension(x509.KeyUsage(*[i in (5, 6) for i in range(9)]), critical=True)
    else:
        usage = [i == 0 for i in range(9)]
        builder = (
            builder.add_extension(x509.KeyUsage(*usage), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.ObjectIdentifier(PROFILE.message_signing_eku)]), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(GENERATED_ID)]), critical=False)
        )
    return builder.sign(issuer_key, sign_with)


def _crl(issuer: str, key, sign_with) -> bytes:
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(_name(issuer))
        .last_update(LONG_AGO)
        .next_update(LONG_AFTER)
        .add_extension(x509.CRLNumber(1), critical=False)
    )
    return builder.sign(key, sign_with).public_bytes(serialization.Encoding.DER)


def generated_path(root_key, root_hash, ca_key, ca_hash, leaf_key):
    """Root, CA and leaf made here: the root signs the CA with root_hash, the CA signs the leaf with ca_hash."""
    root = _issue("Generated root", root_key, "Generated root", root_key, root_hash, ca=True)
    ca = _issue("Generated CA", ca_key, "Generated root", root_key, root_hash, ca=True)
    leaf = _issue("Generated leaf", leaf_key, "Generated CA", ca_key, ca_hash, ca=False)
    crls = CrlStore([_crl("Generated root", root_key, root_hash), _crl("Generated CA", ca_key, ca_hash)])
    pem = serialization.Encoding.DER
    demands = Demands(issuer=GENERATED_ID, anchors=(root.public_bytes(pem),))
    return check([leaf.public_bytes(pem), ca.public_bytes(pem)], demands, crls, PROFILE, NOW)


P256, P384, P224, P521 = ec.SECP256R1, ec.SECP384R1, ec.SECP224R1, ec.SECP521R1
SHA256, SHA384, SHA512 = hashes.SHA256(), hashes.SHA384(), hashes.SHA512()


def test_a_path_under_an_rsa_root_passes() -> None:
    root = rsa.generate_private_key(65537, 3072)
    result = generated_path(root, SHA384, ec.generate_private_key(P256()), SHA256, ec.generate_private_key(P256()))
    assert result.ok, result.failures


def test_rsassa_pss_is_refused() -> None:
    """SB-0242: RSA in the PKCS #1 v1.5 form is allowed, and RSASSA-PSS is not, though the key is of a good size."""
    from cryptography.hazmat.primitives.asymmetric import padding

    ca_key, leaf_key, root_key = (rsa.generate_private_key(65537, 3072), ec.generate_private_key(P256()),
                                  ec.generate_private_key(P256()))
    root = _issue("Generated root", root_key, "Generated root", root_key, SHA256, ca=True)
    ca = _issue("Generated CA", ca_key, "Generated root", root_key, SHA256, ca=True)
    crls = CrlStore([_crl("Generated root", root_key, SHA256), _crl("Generated CA", ca_key, SHA256)])
    pem, demands = serialization.Encoding.DER, Demands(issuer=GENERATED_ID, anchors=(root.public_bytes(serialization.Encoding.DER),))

    def leaf_signed(**how) -> object:
        builder = (
            x509.CertificateBuilder().subject_name(_name("Generated leaf")).issuer_name(_name("Generated CA"))
            .public_key(leaf_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(LONG_AGO).not_valid_after(LONG_AFTER)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(*[i == 0 for i in range(9)]), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.ObjectIdentifier(PROFILE.message_signing_eku)]), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(GENERATED_ID)]), critical=False)
        )
        leaf = builder.sign(ca_key, SHA256, **how)
        return check([leaf.public_bytes(pem), ca.public_bytes(pem)], demands, crls, PROFILE, NOW)

    assert leaf_signed().ok  # PKCS #1 v1.5
    pss = leaf_signed(rsa_padding=padding.PSS(padding.MGF1(SHA256), 32))
    assert "algorithm" in pss.failures and not pss.ok


def test_an_ed25519_ca_passes() -> None:
    result = generated_path(
        ec.generate_private_key(P256()), SHA256, ed25519.Ed25519PrivateKey.generate(), None,
        ec.generate_private_key(P256()),
    )  # fmt: skip
    assert result.ok, result.failures


def test_an_rsa_1024_issuer_fails() -> None:
    ca = rsa.generate_private_key(65537, 1024)
    result = generated_path(ec.generate_private_key(P256()), SHA256, ca, SHA256, ec.generate_private_key(P256()))
    assert "algorithm" in result.failures


def test_ecdsa_with_sha512_fails() -> None:
    ca = ec.generate_private_key(P256())
    result = generated_path(ec.generate_private_key(P256()), SHA256, ca, SHA512, ec.generate_private_key(P256()))
    assert "algorithm" in result.failures


def test_an_issuer_on_p521_fails() -> None:
    ca = ec.generate_private_key(P521())
    result = generated_path(ec.generate_private_key(P256()), SHA256, ca, SHA384, ec.generate_private_key(P256()))
    assert "algorithm" in result.failures


def test_an_anchor_with_a_key_outside_the_list_fails() -> None:
    root = rsa.generate_private_key(65537, 1024)
    result = generated_path(root, SHA256, ec.generate_private_key(P256()), SHA256, ec.generate_private_key(P256()))
    assert "algorithm" in result.failures


def test_a_signing_certificate_on_p224_still_fails() -> None:
    result = generated_path(
        ec.generate_private_key(P256()), SHA256, ec.generate_private_key(P256()), SHA256,
        ec.generate_private_key(P224()),
    )  # fmt: skip
    assert "key" in result.failures and "algorithm" not in result.failures


def test_es384_signer() -> None:
    result = run("ois-y", store("root-ca", "trial-ca"))
    assert result.ok, result.failures


def test_usage() -> None:
    assert "usage" in run("client-v-extra-ku").failures
    assert "usage" in run("client-v-extra-eku").failures
    assert "usage" in run("client-v-ca").failures


# Levels


def test_level_and_minimum() -> None:
    assert run("client-v", min_level="MediumDevice").ok
    assert "level" in run("client-v", min_level="MediumDeviceHardware").failures
    assert run("client-v", min_level=None).ok


def test_at_least() -> None:
    assert at_least("MediumDevice", None, PROFILE)
    assert at_least(None, None, PROFILE)
    assert not at_least(None, "LowDevice", PROFILE)
    assert at_least("MediumDeviceHardware", "MediumDevice", PROFILE)
    assert not at_least("LowDevice", "MediumDevice", PROFILE)


def test_own_policy_needs_a_mapping() -> None:
    held = store("root-ca", "state-a-ca")
    assert "level" in run("client-v-own-policy", held, min_level="LowDevice").failures
    mapped = (PolicyLevel(STATE_A_CA, OWN_POLICY, "MediumDevice"),)
    ok = run("client-v-own-policy", held, min_level="LowDevice", policy_levels=mapped)
    assert ok.ok and ok.level == "MediumDevice"
    other = (PolicyLevel(STATE_B_CA, OWN_POLICY, "MediumDevice"),)
    assert "level" in run("client-v-own-policy", held, min_level="LowDevice", policy_levels=other).failures
    assert run("client-v-own-policy", held, min_level=None).ok


# Revocation


def test_hold_counts_as_revoked() -> None:
    held = run("client-v-hold", store("root-ca", "state-a-ca-119"))
    assert "revoked" in held.failures
    assert held.signer_revocation is not None and held.signer_revocation.reason == "certificateHold"
    assert run("client-v-hold", store("root-ca", "state-a-ca")).ok


def test_revoked_ca() -> None:
    result = run("client-v", store("root-ca-4", "state-a-ca"))
    assert "revoked" in result.failures
    assert result.signer_revocation is None
    assert [r.serial for r in result.revocations] == [2]


def test_stale_crl() -> None:
    assert "crl-stale" in run("client-v", store("root-ca", "state-a-ca-116")).failures
    assert "crl-stale" not in run("client-v", store("root-ca", "state-a-ca-117")).failures


def test_stale_boundary_is_the_grace_exactly() -> None:
    next_update = ts("2026-11-01T15:00:00Z")  # number 117
    held = store("root-ca", "state-a-ca-117")
    assert "crl-stale" not in run("client-v", held, now=next_update + params.CRL_GRACE_S).failures
    assert "crl-stale" in run("client-v", held, now=next_update + params.CRL_GRACE_S + 1).failures


def test_no_crl_held() -> None:
    assert "crl-stale" in run("client-v", store("root-ca")).failures


def test_store_keeps_the_newest() -> None:
    held = store("state-a-ca-116")
    assert held.offer(crl_der("state-a-ca")) is True  # 118
    assert held.offer(crl_der("state-a-ca-116")) is False
    assert held.offer(crl_der("state-a-ca")) is False  # equal
    assert held.offer(crl_der("state-a-ca-119")) is True
    ca = cert_pem("state-a-ca")
    assert x509_number(held.for_ca(ca)) == 119
    assert x509_number(store("state-a-ca-116", "state-a-ca-119", "state-a-ca").for_ca(ca)) == 119
    assert x509_number(store("state-a-ca-119", "state-a-ca-116").for_ca(ca)) == 119
    assert held.offer(b"not a crl") is False


def x509_number(crl: x509.CertificateRevocationList | None) -> int | None:
    """The CRL number of a CRL, or None."""
    return None if crl is None else crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number


def test_crl_of_a_namesake_ca() -> None:
    xa_ca, xb_ca = cert_pem("mock-xa-ca"), cert_pem("mock-xb-ca")
    assert xa_ca.subject == xb_ca.subject
    assert store("mock-xb-ca").for_ca(xa_ca) is None
    assert x509_number(store("mock-xa-ca").for_ca(xa_ca)) == 1
    both = store("mock-xa-ca")
    assert both.offer(crl_der("mock-xb-ca")) is True  # another CA's, though the same name: not older, not equal
    assert both.for_ca(xb_ca).issuer == xb_ca.subject and both.for_ca(xa_ca) is not both.for_ca(xb_ca)


def test_crl_of_a_namesake_ca_is_not_used() -> None:
    """SB-0262: a CRL is a CA's only when its issuer is the CA's subject name and its signature verifies with the CA's
    key: the CRL of the other CA of the same name, with the higher number, neither stands in for it nor replaces it."""
    xa_ca, xb_ca = cert_pem("mock-xa-ca"), cert_pem("mock-xb-ca")
    assert store("mock-xb-ca-3").for_ca(xa_ca) is None  # by name alone it would be taken
    both = store("mock-xa-ca-2", "mock-xb-ca-3")
    assert x509_number(both.for_ca(xa_ca)) == 2 and x509_number(both.for_ca(xb_ca)) == 3
    later = store("mock-xb-ca-3", "mock-xa-ca-2")  # whichever order they arrive in
    assert x509_number(later.for_ca(xa_ca)) == 2 and x509_number(later.for_ca(xb_ca)) == 3


def _der_items(data: bytes) -> list[bytes]:
    """The whole elements (tag, length, content) one after another in DER bytes."""
    items, i = [], 0
    while i < len(data):
        size, start = data[i + 1], i + 2
        if size & 0x80:
            count = size & 0x7F
            size, start = int.from_bytes(data[i + 2 : i + 2 + count], "big"), i + 2 + count
        items.append(data[i : start + size])
        i = start + size
    return items


def _der_element(tag: int, content: bytes) -> bytes:
    """One DER element."""
    size = len(content)
    if size < 0x80:
        return bytes([tag, size]) + content
    raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(raw)]) + raw + content


def _content(element: bytes) -> bytes:
    """The content of one DER element."""
    return element[2 + (element[1] & 0x7F) if element[1] & 0x80 else 2 :]


def _crl_without_next_update(ca: str, number: int) -> bytes:
    """A CRL of one CA of the kit, signed with its key, that gives no next update. The library will not build one,
    so the TBSCertList of one it builds is taken apart, its next update left out, and the result signed again."""
    ca_cert = cert_pem(ca)
    key = serialization.load_pem_private_key((VECTORS / "pki" / f"TEST-ONLY-{ca}.key.pem").read_bytes(), None)
    built = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(datetime.fromtimestamp(NOW - 60, timezone.utc))
        .next_update(datetime.fromtimestamp(NOW + 3600, timezone.utc))
        .add_extension(x509.CRLNumber(number), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    tbs, algorithm, _signature = _der_items(_content(built.public_bytes(serialization.Encoding.DER)))
    fields = _der_items(_content(tbs))
    times = [index for index, element in enumerate(fields) if element[0] in (0x17, 0x18)]
    assert len(times) == 2  # this update, then the next update
    kept = b"".join(element for index, element in enumerate(fields) if index != times[1])
    new_tbs = _der_element(0x30, kept)
    signature = key.sign(new_tbs, ec.ECDSA(hashes.SHA256()))
    return _der_element(0x30, new_tbs + algorithm + _der_element(0x03, b"\x00" + signature))


def test_crl_without_next_update_is_a_failed_fetch() -> None:
    """SB-0262, SB-0263: such a CRL never replaces the last good one and never stands for it; a CA for which only
    such a CRL was offered has none held, so its certificates are refused as for a CRL past its grace."""
    ca = cert_pem("state-a-ca")
    held = store("root-ca", "state-a-ca")
    before = x509_number(held.for_ca(ca))
    offered = _crl_without_next_update("state-a-ca", before + 10)
    assert x509.load_der_x509_crl(offered).next_update_utc is None
    assert x509.load_der_x509_crl(offered).is_signature_valid(ca.public_key())  # it fails by that alone
    assert held.offer(offered) is False
    assert x509_number(held.for_ca(ca)) == before
    only = store("root-ca")
    assert only.offer(offered) is False and only.for_ca(ca) is None
    assert "crl-stale" in run("client-v", only).failures
    assert "crl-stale" not in run("client-v", held).failures


def entry_of(identity: str):
    """The CRL entry the check finds for an authority certificate, state-a-ca number 119."""
    result = run(identity, store("root-ca", "state-a-ca-119"))
    assert "revoked" in result.failures
    return result.signer_revocation


def test_revocation_entries() -> None:
    compromised = entry_of("authority-a-compromised")
    assert compromised.invalidity_date == ts("2026-11-02T08:00:00Z") and compromised.reason == "keyCompromise"
    assert compromised.revoked_at == ts("2026-11-02T11:00:00Z") and compromised.serial == 209
    revoked = entry_of("authority-a-revoked")
    assert revoked.invalidity_date is None and revoked.reason == "keyCompromise"
    superseded = entry_of("authority-a-superseded")
    assert superseded.invalidity_date is None and superseded.reason == "superseded"
    assert entry_of("authority-a-retired").reason == "cessationOfOperation"
    assert entry_of("authority-a-unreasoned").reason is None
    dated = entry_of("authority-a-superseded-dated")
    assert dated.reason == "superseded" and dated.invalidity_date == ts("2026-11-02T08:00:00Z")


def test_kept_despite_revocation() -> None:
    before, between, after = ts("2026-11-02T07:00:00Z"), ts("2026-11-02T09:00:00Z"), ts("2026-11-02T12:00:00Z")

    def kept(identity: str) -> list[bool]:
        entry = entry_of(identity)
        return [kept_despite_revocation(entry, held) for held in (before, between, after, None)]

    assert kept("authority-a-compromised") == [True, False, False, False]
    assert kept("authority-a-revoked") == [False, False, False, False]
    assert kept("authority-a-superseded") == [True, True, False, False]
    assert kept("authority-a-retired") == [True, True, False, False]
    assert kept("authority-a-unreasoned") == [False, False, False, False]
    assert kept("authority-a-superseded-dated") == [True, False, False, False]


def test_a_hold_has_no_special_case_in_what_is_kept() -> None:
    hold = Revocation(211, ts("2026-11-02T11:00:00Z"), None, "certificateHold")
    assert not kept_despite_revocation(hold, ts("2026-11-02T07:00:00Z"))


# Anchors by state


def test_anchors_for_participant() -> None:
    vector = json.loads((VECTORS / "suites" / "aq" / "TV-AQ-116.json").read_text(encoding="utf-8"))
    holdings = load_holdings(vector, VECTORS)
    xa_unit = next(u for u in holdings.states if u.code == "xa")
    assert der("mock-xa-root") in xa_unit.anchors
    assert anchors_for_participant(holdings, "urn:sb:xa:client-v") == xa_unit.anchors
    only_xa = replace(holdings, states=(replace(xa_unit, anchors=(der("mock-xa-root"),)),))
    assert anchors_for_participant(only_xa, "urn:sb:xa:client-v") == (der("mock-xa-root"),)
    assert anchors_for_participant(holdings, "urn:sb:test:client-v") == holdings.trust_anchors
    assert anchors_for_participant(holdings, "urn:sb:zz:client-v") == ()
    assert anchors_for_participant(holdings, "not-an-id") == ()
    assert anchors_for_participant(holdings, "urn:sb:XA:client-v") == ()


def test_state_of_authority() -> None:
    vector = json.loads((VECTORS / "suites" / "aq" / "TV-AQ-001.json").read_text(encoding="utf-8"))
    holdings = load_holdings(vector, VECTORS)
    unit = state_of_authority(holdings, "urn:sb:test:authority-a")
    assert unit is not None and unit.code == "xa"
    assert state_of_authority(holdings, "urn:sb:test:nobody") is None
