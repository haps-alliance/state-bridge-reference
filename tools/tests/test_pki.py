"""The test-only PKI and the certificate check."""
from __future__ import annotations

import base64

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from conftest import REPO
from protocol_helpers import WORLD, anchors_and_crls, check_leaf, epoch, world_pki
from sbtools import certcheck, pki as pkimod

BUILT = pkimod.build(world_pki())
LEAF_EXTENSIONS = ["2.5.29.19", "2.5.29.15", "2.5.29.37", "2.5.29.17", "2.5.29.32", "2.5.29.31", "2.5.29.14", "2.5.29.35"]
NO_CRL_DP_EXTENSIONS = [o for o in LEAF_EXTENSIONS if o != "2.5.29.31"]


def test_pki_leaf_profile():
    eku = WORLD["pki"]["message_signing_eku"]
    for spec in WORLD["pki"]["leaves"]:
        cert = BUILT.identities[spec["name"]].cert
        assert [e.oid.dotted_string for e in cert.extensions] == (NO_CRL_DP_EXTENSIONS if spec.get("no_crl_dp") else LEAF_EXTENSIONS)
        ext = cert.extensions
        bc = ext.get_extension_for_class(x509.BasicConstraints)
        assert bc.critical and bc.value.ca is bool(spec.get("ca")) and bc.value.path_length == (0 if spec.get("ca") else None)
        ku = ext.get_extension_for_class(x509.KeyUsage)
        wanted = set(spec.get("key_usage", ["digital_signature"]))
        assert ku.critical and {n for n in ("digital_signature", "content_commitment", "key_encipherment", "data_encipherment",
                                            "key_agreement", "key_cert_sign", "crl_sign") if getattr(ku.value, n)} == wanted
        e = ext.get_extension_for_class(x509.ExtendedKeyUsage)
        assert not e.critical and [o.dotted_string for o in e.value] == spec.get("eku", [eku])
        san = list(ext.get_extension_for_class(x509.SubjectAlternativeName).value)
        assert san == [*map(x509.UniformResourceIdentifier, spec.get("san_uris", [spec["participant"]])),
                       *map(x509.DNSName, spec.get("san_dns", [spec["host"]]))]
        policies = ext.get_extension_for_class(x509.CertificatePolicies).value
        levels = list(WORLD["pki"]["levels"])
        if "policies" in spec:
            expected = list(spec["policies"])
        else:
            # Doc 10169 §7.1.6: every level up to and including the leaf's own.
            expected = [WORLD["pki"]["levels"][n] for n in levels[: levels.index(spec["level"]) + 1]]
        assert [p.policy_identifier.dotted_string for p in policies] == expected
        if spec.get("no_crl_dp"):
            assert x509.CRLDistributionPoints.oid not in [e.oid for e in cert.extensions]
        else:
            dps = ext.get_extension_for_class(x509.CRLDistributionPoints).value
            assert len(dps) == 1 and [n.value for n in dps[0].full_name] == [f"{WORLD['pki']['crl_base']}{spec['issuer']}.crl"]
        issuer = BUILT.identities[spec["issuer"]]
        aki = ext.get_extension_for_class(x509.AuthorityKeyIdentifier).value
        assert aki.key_identifier == x509.SubjectKeyIdentifier.from_public_key(issuer.key.public_key()).digest
        cert.verify_directly_issued_by(issuer.cert)
        # Doc 10169 Table 7E, decision 0038: the subject's O and C are its CA's.
        for oid in (x509.oid.NameOID.ORGANIZATION_NAME, x509.oid.NameOID.COUNTRY_NAME):
            assert cert.subject.get_attributes_for_oid(oid) == issuer.cert.subject.get_attributes_for_oid(oid) != []


def test_pki_ca_profile():
    for spec in [WORLD["pki"]["root"], *WORLD["pki"]["cas"]]:
        ident = BUILT.identities[spec["name"]]
        ext = ident.cert.extensions
        bc = ext.get_extension_for_class(x509.BasicConstraints)
        assert bc.critical and bc.value.ca and bc.value.path_length == (None if ident.kind == "root" else 0)
        ku = ext.get_extension_for_class(x509.KeyUsage)
        assert ku.critical and ku.value.key_cert_sign and ku.value.crl_sign and not ku.value.digital_signature
        policies = ext.get_extension_for_class(x509.CertificatePolicies).value
        assert [p.policy_identifier.dotted_string for p in policies] == ["2.5.29.32.0"]


def _write(files: dict[str, bytes], folder):
    folder.mkdir()
    for name, data in files.items():
        (folder / name).write_bytes(data)


def test_pki_deterministic(tmp_path):
    first, second = tmp_path / "one", tmp_path / "two"
    _write(pkimod.build(world_pki()).files(), first)
    _write(pkimod.build(world_pki()).files(), second)
    names = sorted(p.name for p in first.iterdir())
    assert names == sorted(p.name for p in second.iterdir()) and len(names) > 30
    for name in names:
        assert (first / name).read_bytes() == (second / name).read_bytes(), name


def test_pki_test_only_labels():
    files = BUILT.files()
    for name in files:
        assert name == "pki.json" or name.startswith("TEST-ONLY-"), name
    assert b"TEST-ONLY" in files["pki.json"]
    for ident in BUILT.identities.values():
        assert "TEST-ONLY" in ident.cert.subject.rfc4514_string()
    for name, data in files.items():
        if name.endswith(".pem"):
            assert data.startswith(b"TEST-ONLY"), name
    # Every name in the world round-trips through the parser.
    for spec in [WORLD["pki"]["root"], *WORLD["pki"]["cas"], *WORLD["pki"]["leaves"]]:
        assert pkimod.parse_name(spec["subject"]).rfc4514_string() == spec["subject"]
    with pytest.raises(ValueError):
        pkimod.parse_name("cn=Test")  # a name that does not write back as given is refused


def test_pki_x5c_and_signature_hash():
    leaf = BUILT.identities["ois-y"]  # a P-384 leaf under a P-256 CA
    assert len(leaf.x5c) == 2 and leaf.curve == "P-384"
    assert leaf.cert.signature_hash_algorithm.name == "sha256"
    assert BUILT.identities["root-ca"].x5c and len(BUILT.identities["client-v"].x5c) == 2


def fresh_world():
    """CRLs current in December, so that dates and CRL staleness can be told apart."""
    return world_pki(this_update="2026-12-29T00:00:00Z", next_update="2026-12-31T00:00:00Z")


def test_certcheck_ok_and_path():
    at = WORLD["time"]
    assert check_leaf(BUILT, "client-v", at).ok
    result = check_leaf(BUILT, "client-v", at)
    assert [number for _, number in result.crls_used] == [118, 3]
    anchors, crls = anchors_and_crls(BUILT)
    ident = BUILT.identities["client-v"]
    kw = dict(participant=ident.participant, named_cas=None, min_level=None,
              eku_oid=WORLD["pki"]["message_signing_eku"], levels=WORLD["pki"]["levels"])
    assert certcheck.check_certificate(ident.x5c, at, [], crls, **kw).reason == "path"
    # The root and extra certificates in x5c are tolerated.
    assert certcheck.check_certificate([*ident.x5c, BUILT.identities["root-ca"].x5c[0]], at, anchors, crls, **kw).ok
    assert certcheck.check_certificate(["!!"], at, anchors, crls, **kw).reason == "path"


def test_certcheck_expired_with_leeway():
    built = pkimod.build(fresh_world())
    not_after = epoch("2026-12-30T00:00:00Z")
    assert check_leaf(built, "client-v", not_after + 20).ok
    result = check_leaf(built, "client-v", not_after + 40)
    assert not result.ok and result.reason == "dates"
    before = epoch("2026-10-01T00:00:00Z")
    assert check_leaf(built, "client-v", before - 20).reason != "dates"
    assert check_leaf(built, "client-v", before - 40).reason == "dates"


def test_certcheck_participant():
    result = check_leaf(BUILT, "client-v", WORLD["time"], participant="urn:sb:test:client-w")
    assert not result.ok and result.reason == "participant"


def test_certcheck_revoked():
    w = world_pki()
    next(c for c in w["crls"] if c.get("name", c["issuer"]) == "state-a-ca")["revoked"] = [
        {"serial": 203, "revoked_at": "2026-11-01T00:00:00Z", "reason": "key_compromise"}]
    built = pkimod.build(w)
    result = check_leaf(built, "client-v", WORLD["time"])
    assert not result.ok and result.reason == "revoked"
    assert check_leaf(built, "client-w", WORLD["time"]).ok  # another serial is untouched


def test_certcheck_crl_stale():
    next_update = epoch("2026-11-03T06:00:00Z")
    result = check_leaf(BUILT, "client-v", next_update + 24 * 3600 + 1)
    assert not result.ok and result.reason == "crl-stale"
    assert check_leaf(BUILT, "client-v", next_update + 23 * 3600).ok
    assert check_leaf(BUILT, "client-v", next_update + 24 * 3600).ok


def test_certcheck_crl_missing():
    anchors, crls = anchors_and_crls(BUILT)
    ident = BUILT.identities["client-v"]
    kw = dict(participant=ident.participant, named_cas=None, min_level=None,
              eku_oid=WORLD["pki"]["message_signing_eku"], levels=WORLD["pki"]["levels"])
    without = [c for c in crls if c.issuer != BUILT.identities["state-a-ca"].cert.subject]
    assert certcheck.check_certificate(ident.x5c, WORLD["time"], anchors, without, **kw).reason == "crl-missing"
    # A CRL signed by another key does not count.
    forged = [*without, BUILT.crls["state-b-ca"]]
    assert certcheck.check_certificate(ident.x5c, WORLD["time"], anchors, forged, **kw).reason == "crl-missing"


def test_certcheck_ca_not_named():
    state_a = pkimod.parse_name(WORLD["pki"]["cas"][0]["subject"]).rfc4514_string()
    state_b = pkimod.parse_name(WORLD["pki"]["cas"][1]["subject"]).rfc4514_string()
    result = check_leaf(BUILT, "authority-b", WORLD["time"], named_cas=[state_a])
    assert not result.ok and result.reason == "ca-not-named"
    assert check_leaf(BUILT, "authority-b", WORLD["time"], named_cas=[state_a, state_b]).ok


def _client_v_with_san(names: list) -> list[str]:
    """Client V's certificate re-issued by its CA with other subjectAltName entries, as an x5c."""
    leaf, ca = BUILT.identities["client-v"], BUILT.identities["state-a-ca"]
    old = leaf.cert
    builder = (x509.CertificateBuilder().subject_name(old.subject).issuer_name(old.issuer).public_key(old.public_key())
               .serial_number(old.serial_number + 1000)
               .not_valid_before(old.not_valid_before_utc).not_valid_after(old.not_valid_after_utc))
    for ext in old.extensions:
        value = x509.SubjectAlternativeName(names) if isinstance(ext.value, x509.SubjectAlternativeName) else ext.value
        builder = builder.add_extension(value, critical=ext.critical)
    cert = builder.sign(ca.key, pkimod.hash_for(ca.key))
    return [base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode("ascii")] + leaf.x5c[1:]


def test_certcheck_participant_among_other_names():
    """SB-0221, SB-0246, design 2.25: exactly one participant ID; the names a CA's profile requires besides it,
    such as Doc 10169 §10.2.4's host name, do not fail the check. Two participant IDs, or none, do."""
    anchors, crls = anchors_and_crls(BUILT)
    me = "urn:sb:test:client-v"
    kw = dict(participant=me, named_cas=None, min_level=None,
              eku_oid=BUILT.world_pki["message_signing_eku"], levels=BUILT.world_pki["levels"])
    uri, dns = x509.UniformResourceIdentifier, x509.DNSName
    for names in ([uri(me), dns("client-v.example.test")], [uri("https://client-v.example.test"), uri(me)]):
        assert certcheck.check_certificate(_client_v_with_san(names), WORLD["time"], anchors, crls, **kw).ok, names
    for names in ([uri(me), uri("urn:sb:test:client-w")], [dns("client-v.example.test")]):
        result = certcheck.check_certificate(_client_v_with_san(names), WORLD["time"], anchors, crls, **kw)
        assert not result.ok and result.reason == "participant", names


def test_certcheck_usage_and_level():
    assert check_leaf(BUILT, "client-v", WORLD["time"], eku_oid="1.2.3").reason == "usage"
    assert check_leaf(BUILT, "client-v", WORLD["time"], min_level="MediumDevice").ok
    assert check_leaf(BUILT, "client-v", WORLD["time"], min_level="MediumDeviceHardware").reason == "level"
    assert check_leaf(BUILT, "client-v", WORLD["time"], min_level="LowDevice").ok


# --- Algorithms and levels (decisions 0039, 0040) ---------------------------------------------------------

from datetime import datetime, timedelta, timezone  # noqa: E402

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402

_NOW = datetime.fromtimestamp(WORLD["time"], timezone.utc)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, cn)])


def _ca_cert(key, subject, issuer_name, signer, hash_alg):
    builder = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(issuer_name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_NOW - timedelta(days=30)).not_valid_after(_NOW + timedelta(days=300))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
    )
    return builder.sign(signer, hash_alg)


def _crl(issuer_cert, issuer_key):
    return (
        x509.CertificateRevocationListBuilder().issuer_name(issuer_cert.subject)
        .last_update(_NOW - timedelta(hours=8)).next_update(_NOW + timedelta(hours=16))
        .add_extension(x509.CRLNumber(1), critical=False).sign(issuer_key, hashes.SHA256())
    )


def _chain(*, root_key=None, ca_key=None, leaf_key=None, leaf_hash=None):
    """An in-test root, issuing CA and leaf, with client-v's extensions on the leaf, and current CRLs.
    Returns (x5c, anchors, crls)."""
    root_key = root_key or rsa.generate_private_key(65537, 2048)
    ca_key = ca_key or rsa.generate_private_key(65537, 2048)
    leaf_key = leaf_key or ec.generate_private_key(ec.SECP256R1())
    root = _ca_cert(root_key, _name("test root"), _name("test root"), root_key, hashes.SHA256())
    ca = _ca_cert(ca_key, _name("test ca"), root.subject, root_key, hashes.SHA256())
    model = BUILT.identities["client-v"].cert
    builder = (
        x509.CertificateBuilder().subject_name(model.subject).issuer_name(ca.subject).public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_NOW - timedelta(days=30)).not_valid_after(_NOW + timedelta(days=30))
    )
    for ext in model.extensions:
        builder = builder.add_extension(ext.value, ext.critical)
    leaf = builder.sign(ca_key, leaf_hash or hashes.SHA256())
    der = lambda c: base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode("ascii")  # noqa: E731
    crls = [_crl(root, root_key), _crl(ca, ca_key)]
    return [der(leaf), der(ca)], [root], crls


def _run_chain(x5c, anchors, crls):
    ident = BUILT.identities["client-v"]
    return certcheck.check_certificate(
        x5c, WORLD["time"], anchors, crls, participant=ident.participant, named_cas=None, min_level=None,
        eku_oid=WORLD["pki"]["message_signing_eku"], levels=WORLD["pki"]["levels"])


def test_certcheck_rsa_ca_chain():
    """SB-0242, decision 0039: an RSA-2048 root and CA signing with SHA-256 are acceptable above an EC leaf."""
    result = _run_chain(*_chain())
    assert (result.ok, result.reason) == (True, None)


def test_certcheck_signature_outside_table_7a():
    """SB-0242: ECDSA with SHA-512 is not in Table 7A."""
    ec_root, ec_ca = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    result = _run_chain(*_chain(root_key=ec_root, ca_key=ec_ca, leaf_hash=hashes.SHA512()))
    assert (result.ok, result.reason) == (False, "algorithm")


def test_certcheck_leaf_key_on_p256_or_p384():
    """SB-0256: an RSA-2048 leaf key is refused, whatever its chain."""
    result = _run_chain(*_chain(leaf_key=rsa.generate_private_key(65537, 2048)))
    assert (result.ok, result.reason) == (False, "algorithm")


def test_certcheck_small_rsa_ca():
    """SB-0242: an RSA-1024 issuing CA is below the floor."""
    result = _run_chain(*_chain(ca_key=rsa.generate_private_key(65537, 1024)))
    assert (result.ok, result.reason) == (False, "algorithm")


def test_certcheck_policy_levels():
    """SB-0230, decision 0040: a CA's own policy OID counts at the level a statement maps it to, for that CA only."""
    own = BUILT.identities["client-v-own-policy"]
    anchors, crls = anchors_and_crls(BUILT)
    oid = "1.3.6.1.4.1.32473.1.1"

    def run(policy_levels, min_level="MediumDevice"):
        return certcheck.check_certificate(
            own.x5c, WORLD["time"], anchors, crls, participant=own.participant, named_cas=None, min_level=min_level,
            eku_oid=WORLD["pki"]["message_signing_eku"], levels=WORLD["pki"]["levels"], policy_levels=policy_levels)

    def entry(ca, level="MediumDevice"):
        return [{"ca": BUILT.identities[ca].cert.subject.rfc4514_string(), "policy": oid, "level": level}]

    ok = run(entry("state-a-ca"))
    assert (ok.ok, ok.reason) == (True, None)  # (a)
    wrong_ca = run(entry("state-b-ca"))
    assert (wrong_ca.ok, wrong_ca.reason) == (False, "level")  # (b)
    none = run(None)
    assert (none.ok, none.reason) == (False, "level")  # (c)
    too_low = run(entry("state-a-ca"), min_level="MediumDeviceHardware")
    assert (too_low.ok, too_low.reason) == (False, "level")  # (d)


# --- The new shapes of W0b: CRL issues by name, leaf options, P-521 -------------------------------------------------

BASE_CRLS = ["root-ca", "state-a-ca", "state-b-ca", "trial-ca"]


def _check_with(built, name: str, crl_for_a: str | None = None, at: int | None = None, **kw):
    """certcheck at T0 under the root, with the base CRLs, State A's replaced by the issue named crl_for_a."""
    anchors = [built.identities["root-ca"].cert]
    chosen = {n: built.crls[crl_for_a if n == "state-a-ca" and crl_for_a else n] for n in BASE_CRLS}
    crls = list(chosen.values())
    ident = built.identities[name]
    args = dict(participant=ident.participant, named_cas=None, min_level=None,
                eku_oid=built.world_pki["message_signing_eku"], levels=built.world_pki["levels"])
    args.update(kw)
    return certcheck.check_certificate(ident.x5c, WORLD["time"] if at is None else at, anchors,
                                       crls, **args)


def test_crl_issues_by_name():
    files = BUILT.files()
    assert "TEST-ONLY-state-a-ca.crl.pem" in files and "TEST-ONLY-state-a-ca-119.crl.pem" in files
    a, a119 = BUILT.crls["state-a-ca"], BUILT.crls["state-a-ca-119"]
    assert a.issuer == a119.issuer == BUILT.identities["state-a-ca"].cert.subject
    assert a.fingerprint(hashes.SHA256()) != a119.fingerprint(hashes.SHA256())
    listed = {e["name"]: e for e in BUILT.index()["crls"]}
    assert listed["state-a-ca"] == {"name": "state-a-ca", "issuer": "state-a-ca", "number": 118, "file": "TEST-ONLY-state-a-ca.crl.pem"}
    assert listed["state-a-ca-119"] == {"name": "state-a-ca-119", "issuer": "state-a-ca", "number": 119,
                                        "file": "TEST-ONLY-state-a-ca-119.crl.pem"}
    assert {"state-a-ca-116", "state-a-ca-117"} <= set(listed)
    w = world_pki()
    w["crls"].append(dict(next(c for c in w["crls"] if c.get("name") == "state-a-ca-119")))
    with pytest.raises(ValueError):
        pkimod.build(w)


def test_crl_119_entries():
    crl = BUILT.crls["state-a-ca-119"]
    entries = {r.serial_number: r for r in crl}
    assert set(entries) == {209, 210, 211, 221, 222, 223, 224}

    def reason(r):
        return r.extensions.get_extension_for_class(x509.CRLReason).value.reason

    inv = entries[209].extensions.get_extension_for_class(x509.InvalidityDate).value.invalidity_date_utc
    assert reason(entries[209]) == x509.ReasonFlags.key_compromise and inv.isoformat() == "2026-11-02T08:00:00+00:00"
    assert reason(entries[210]) == x509.ReasonFlags.key_compromise
    with pytest.raises(x509.ExtensionNotFound):
        entries[210].extensions.get_extension_for_class(x509.InvalidityDate)
    assert reason(entries[211]) == x509.ReasonFlags.certificate_hold
    # Decision 0058: superseded, cessation of operation and no reason, each with no invalidity date; superseded with one.
    assert reason(entries[221]) == x509.ReasonFlags.superseded
    assert reason(entries[222]) == x509.ReasonFlags.cessation_of_operation
    assert reason(entries[224]) == x509.ReasonFlags.superseded
    for serial in (221, 222, 223):
        with pytest.raises(x509.ExtensionNotFound):
            entries[serial].extensions.get_extension_for_class(x509.InvalidityDate)
    with pytest.raises(x509.ExtensionNotFound):
        entries[223].extensions.get_extension_for_class(x509.CRLReason)
    inv224 = entries[224].extensions.get_extension_for_class(x509.InvalidityDate).value.invalidity_date_utc
    assert inv224.isoformat() == "2026-11-02T08:00:00+00:00"
    assert {r.revocation_date_utc.isoformat() for r in crl} == {"2026-11-02T11:00:00+00:00"}


def test_leaf_options():
    ids = BUILT.identities

    def ext(name, cls):
        return ids[name].cert.extensions.get_extension_for_class(cls).value

    bc = ext("client-v-ca", x509.BasicConstraints)
    assert bc.ca and bc.path_length == 0
    assert ext("client-v-extra-ku", x509.KeyUsage).key_encipherment
    assert [o.dotted_string for o in ext("client-v-extra-eku", x509.ExtendedKeyUsage)] == [
        WORLD["pki"]["message_signing_eku"], "1.3.6.1.5.5.7.3.1"]
    san = ext("client-v-two-ids", x509.SubjectAlternativeName)
    assert san.get_values_for_type(x509.UniformResourceIdentifier) == ["urn:sb:test:client-v", "urn:sb:test:client-u"]
    with pytest.raises(x509.ExtensionNotFound):
        ids["client-v-no-crl-dp"].cert.extensions.get_extension_for_class(x509.CRLDistributionPoints)
    assert ids["client-v-p521"].cert.public_key().curve.name == "secp521r1"
    def raw(name):
        return ids[name].key.private_numbers().private_value
    assert raw("client-v-renewed") != raw("client-v")
    # san_dns, on a copy of the world only: world.json keeps its leaves as W0b set them.
    w = world_pki()
    next(leaf for leaf in w["leaves"] if leaf["name"] == "client-v-two-ids")["san_dns"] = ["a.example.test", "b.example.test"]
    dns = pkimod.build(w).identities["client-v-two-ids"].cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert dns.get_values_for_type(x509.DNSName) == ["a.example.test", "b.example.test"]


def test_certificate_check_refuses_each_shape():
    for name, reason in [("client-v-ca", "usage"), ("client-v-extra-ku", "usage"), ("client-v-extra-eku", "usage"),
                         ("client-v-two-ids", "participant"), ("client-v-p521", "algorithm"),
                         ("authority-a-expired", "dates")]:
        result = _check_with(BUILT, name)
        assert not result.ok and result.reason == reason, (name, result.reason)
    assert _check_with(BUILT, "client-v-renewed").ok


def test_crl_issues_decide_the_check():
    for name in ["client-v-hold", "authority-a-compromised", "authority-a-revoked"]:
        result = _check_with(BUILT, name, "state-a-ca-119")
        assert not result.ok and result.reason == "revoked", name
    assert _check_with(BUILT, "client-v", "state-a-ca-119").ok
    result = _check_with(BUILT, "client-v", "state-a-ca-116")
    assert not result.ok and result.reason == "crl-stale"
    assert _check_with(BUILT, "client-v", "state-a-ca-117").ok


def test_p521_order():
    n = pkimod._CURVES["P-521"][3]
    ec.derive_private_key(n - 1, ec.SECP521R1())
    with pytest.raises(ValueError):
        ec.derive_private_key(n, ec.SECP521R1())


def test_signed_check_ignores_other_crl_issues(monkeypatch):
    from checks import schemas as schemas_check
    from checks import signed
    assert "state-a-ca-116" in BUILT.crls
    assert schemas_check.check(REPO) == []
    # What load_trust loads, not only which CRL survives: exactly each CA's base issue (root 3, State B 7, trial 21,
    # State A 118). A loader that read every CRL file would also pass 116, 117 and 119.
    seen = []
    real = certcheck.load_crl
    monkeypatch.setattr(signed.certcheck, "load_crl", lambda pem: seen.append(real(pem)) or seen[-1])
    trust = signed.load_trust(REPO)
    assert sorted(c.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number for c in seen) == [3, 7, 21, 118]
    state_a = BUILT.identities["state-a-ca"].cert.subject
    held_a = [c for c in trust.crls if c.issuer == state_a]
    assert [c.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number for c in held_a] == [118]


def _crls_replacing(*issues: str) -> list:
    """The base CRLs of check_leaf, with the named issues (keys of the built PKI's `crls`) in place of their issuers' own."""
    _, crls = anchors_and_crls(BUILT)
    for name in issues:
        crls = [c for c in crls if c.issuer != BUILT.crls[name].issuer] + [BUILT.crls[name]]
    return crls


def _check_under_crls(name: str, crls: list) -> certcheck.CertResult:
    ident = BUILT.identities[name]
    anchors, _ = anchors_and_crls(BUILT)
    return certcheck.check_certificate(
        ident.x5c, WORLD["time"], anchors, crls, participant=ident.participant, named_cas=None, min_level=None,
        eku_oid=WORLD["pki"]["message_signing_eku"], levels=WORLD["pki"]["levels"])


def test_revoked_entries_reported():
    """SB-1022, SB-1023: the check reports each revoked certificate of the path with its invalidity date, if any."""
    crls = _crls_replacing("state-a-ca-119")
    ca_subject = BUILT.identities["state-a-ca"].cert.subject.rfc4514_string()
    compromised = _check_under_crls("authority-a-compromised", crls)
    assert not compromised.ok and compromised.reason == "revoked"
    assert compromised.revoked == [{
        "serial": 209, "issuer": ca_subject, "revoked_at": epoch("2026-11-02T11:00:00Z"),
        "invalidity_date": epoch("2026-11-02T08:00:00Z"), "reason": "key_compromise"}]
    revoked = _check_under_crls("authority-a-revoked", crls)
    assert revoked.reason == "revoked" and len(revoked.revoked) == 1
    assert revoked.revoked[0]["serial"] == 210 and revoked.revoked[0]["invalidity_date"] is None
    clean = _check_under_crls("client-v", crls)
    assert clean.ok and clean.revoked == []


def test_sha512_leaf():
    """SB-0242: a certificate signed with SHA-512 is outside Doc 10169 Table 7A."""
    leaf = BUILT.identities["client-v-sha512"]
    assert leaf.cert.signature_hash_algorithm.name == "sha512"
    assert leaf.participant == "urn:sb:test:client-v" and leaf.cert.serial_number == 220
    result = check_leaf(BUILT, "client-v-sha512", WORLD["time"])
    assert not result.ok and result.reason == "algorithm"
    world = world_pki()
    next(s for s in world["leaves"] if s["name"] == "client-v-sha512")["signature_hash"] = "SHA-384"
    with pytest.raises(ValueError, match="client-v-sha512"):
        pkimod.build(world)


def test_root_crl_revokes_state_a_ca():
    """SB-0243: the root's CRL 4 lists State A's CA (serial 2), so a leaf under it fails as revoked."""
    result = _check_under_crls("client-v", _crls_replacing("root-ca-4"))
    assert not result.ok and result.reason == "revoked"
    assert [e["serial"] for e in result.revoked] == [2]
    assert check_leaf(BUILT, "client-v", WORLD["time"]).ok  # with the root's CRL 3, it passes
