"""The test-only PKI: a root, issuing CAs and leaves with keys derived from a published seed.

Everything here is TEST-ONLY. The keys follow from the seed in the test world (fixtures/world.json in the vectors folder), so
regenerating gives every byte again. Nothing signed with them is worth anything.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: F401

from pathlib import Path

from . import jws
from .paths import vectors_dir

WORLD_FILE = (vectors_dir(Path(".")) / "fixtures" / "world.json").as_posix()
BANNER = (
    f"TEST-ONLY. Derived from the seed published in {WORLD_FILE}.\n"
    "Never use for anything but the State Bridge tests.\n"
)
_CURVES = {
    "P-256": (ec.SECP256R1, hashlib.sha256, hashes.SHA256,
              0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551),
    "P-384": (ec.SECP384R1, hashlib.sha384, hashes.SHA384,
              0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973),
    # For leaves and keys only: jws.py signs nothing with it (a vector shows such a certificate through $x5c:).
    "P-521": (ec.SECP521R1, hashlib.sha512, hashes.SHA512,
              0x1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409),
}
_CURVE_BY_NAME = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}
ANY_POLICY = "2.5.29.32.0"


def parse_time(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def derive_key(seed: str, name: str, curve: str) -> ec.EllipticCurvePrivateKey:
    """The private scalar is 1 + (HMAC(seed, "sb-test-key:" + name) mod (n - 1))."""
    curve_cls, hash_fn, _, order = _CURVES[curve]
    x = int.from_bytes(hmac.new(seed.encode("utf-8"), b"sb-test-key:" + name.encode("utf-8"), hash_fn).digest(), "big")
    return ec.derive_private_key(1 + (x % (order - 1)), curve_cls())


def hash_for(key: ec.EllipticCurvePrivateKey) -> hashes.HashAlgorithm:
    return _CURVES[_CURVE_BY_NAME[key.curve.name]][2]()


def parse_name(text: str) -> x509.Name:
    """Parse an RFC 4514 name and prove it writes back as the same string."""
    name = x509.Name.from_rfc4514_string(text)
    if name.rfc4514_string() != text:
        raise ValueError(f"name does not round-trip: {text!r} -> {name.rfc4514_string()!r}")
    return name


def pem_cert(cert: x509.Certificate) -> bytes:
    return BANNER.encode() + cert.public_bytes(serialization.Encoding.PEM)


def pem_key(key: ec.EllipticCurvePrivateKey) -> bytes:
    return BANNER.encode() + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def pem_crl(crl: x509.CertificateRevocationList) -> bytes:
    return BANNER.encode() + crl.public_bytes(serialization.Encoding.PEM)


def cert_file(name: str) -> str:
    return f"TEST-ONLY-{name}.cert.pem"


def key_file(name: str) -> str:
    return f"TEST-ONLY-{name}.key.pem"


def crl_file(name: str) -> str:
    return f"TEST-ONLY-{name}.crl.pem"


@dataclass
class Identity:
    name: str
    kind: str  # root, ca or leaf
    spec: dict
    key: ec.EllipticCurvePrivateKey
    cert: x509.Certificate
    der: bytes
    thumbprint: str
    x5c: list[str]
    participant: str | None
    issuer: str | None
    curve: str


@dataclass
class Pki:
    world_pki: dict
    identities: dict[str, Identity] = field(default_factory=dict)
    crls: dict[str, x509.CertificateRevocationList] = field(default_factory=dict)

    def header(self, signer: str, typ: str) -> dict:
        ident = self.identities[signer]
        return {"alg": "ES256" if ident.curve == "P-256" else "ES384", "typ": typ,
                "x5c": list(ident.x5c), "x5t#S256": ident.thumbprint}

    def sign(self, signer: str, typ: str, claims: dict, header_override: dict | None = None) -> str:
        header = self.header(signer, typ)
        if header_override:
            header.update(header_override)
        return jws.sign(header, claims, self.identities[signer].key)

    def sign_with_duplicate(self, signer: str, typ: str, claims: dict, header_override: dict | None, duplicate: dict) -> str:
        """As `sign`, with one member written twice in the header or in the claims (see generate.Builder._modify_and_sign)."""
        header = self.header(signer, typ)
        if header_override:
            header.update(header_override)
        where, path, value = duplicate["in"], duplicate["path"], duplicate["value"]
        if where not in ("claims", "header"):
            raise ValueError(f"duplicate in {where!r}: it is the claims or the header")
        key = self.identities[signer].key
        if where == "claims":
            return jws.sign(header, claims, key, claims_bytes=jws.json_bytes_with_duplicate(claims, path, value))
        return jws.sign(header, claims, key, header_bytes=jws.json_bytes_with_duplicate(header, path, value))

    def subject(self, name: str) -> str:
        return self.identities[name].cert.subject.rfc4514_string()

    def files(self) -> dict[str, bytes]:
        """Every file of the vectors folder's pki/, by file name, with pki.json last."""
        out: dict[str, bytes] = {}
        for name, ident in self.identities.items():
            out[cert_file(name)] = pem_cert(ident.cert)
            out[key_file(name)] = pem_key(ident.key)
        for name, crl in self.crls.items():
            out[crl_file(name)] = pem_crl(crl)
        out["pki.json"] = json_dump(self.index()).encode("utf-8")
        return out

    def index(self) -> dict:
        identities = []
        for name, i in self.identities.items():
            entry = {"name": name, "kind": i.kind}
            if i.participant:
                entry["participant"] = i.participant
            entry.update({
                "subject": i.cert.subject.rfc4514_string(), "serial": i.cert.serial_number,
                "not_before": i.spec["not_before"], "not_after": i.spec["not_after"], "curve": i.curve,
                "cert_file": cert_file(name), "key_file": key_file(name),
                "sha256": i.thumbprint, "x5c": i.x5c,
            })
            identities.append(entry)
        crls = []
        for crl_spec in self.world_pki["crls"]:
            name = crl_name(crl_spec)
            crls.append({"name": name, "issuer": crl_spec["issuer"], "number": crl_spec["number"], "file": crl_file(name)})
        return {
            "about": f"TEST-ONLY. Index of the mock PKI generated from {WORLD_FILE} by make regen.",
            "identities": identities, "crls": crls,
        }


def crl_name(crl_spec: dict) -> str:
    """A CRL issue's name: its own `name`, else its issuer's."""
    return crl_spec.get("name", crl_spec["issuer"])


def json_dump(obj: object) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=2) + "\n"


def _key_usage(**flags: bool) -> x509.KeyUsage:
    names = ["digital_signature", "content_commitment", "key_encipherment", "data_encipherment",
             "key_agreement", "key_cert_sign", "crl_sign", "encipher_only", "decipher_only"]
    return x509.KeyUsage(**{n: flags.get(n, False) for n in names})


def _crl_dp(url: str) -> x509.CRLDistributionPoints:
    return x509.CRLDistributionPoints([x509.DistributionPoint(
        full_name=[x509.UniformResourceIdentifier(url)], relative_name=None, reasons=None, crl_issuer=None)])


def build(world_pki: dict) -> Pki:
    """Build every key, certificate and CRL of world.pki, in memory."""
    seed = world_pki["seed"]
    levels = world_pki["levels"]
    crl_base = world_pki["crl_base"]
    pki = Pki(world_pki)

    def leaf_policies(spec: dict) -> list[str]:
        if "policies" in spec:
            return list(spec["policies"])
        if "level" not in spec:
            return []
        names = list(levels)
        return [levels[n] for n in names[: names.index(spec["level"]) + 1]]

    def make(spec: dict, kind: str, issuer: Identity | None) -> Identity:
        name = spec["name"]
        key = derive_key(seed, name, spec["curve"])
        subject = parse_name(spec["subject"])
        issuer_name = issuer.cert.subject if issuer else subject
        signing_key = issuer.key if issuer else key
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject).issuer_name(issuer_name).public_key(key.public_key())
            .serial_number(spec["serial"])
            .not_valid_before(parse_time(spec["not_before"])).not_valid_after(parse_time(spec["not_after"]))
        )
        ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
        if kind == "leaf":
            usage = {n: True for n in spec.get("key_usage", ["digital_signature"])}
            ekus = spec.get("eku", [world_pki["message_signing_eku"]])
            names = [x509.UniformResourceIdentifier(u) for u in spec.get("san_uris", [spec["participant"]])]
            names += [x509.DNSName(h) for h in spec.get("san_dns", [spec["host"]])]
            builder = (
                builder
                .add_extension(x509.BasicConstraints(ca=bool(spec.get("ca")), path_length=0 if spec.get("ca") else None), critical=True)
                .add_extension(_key_usage(**usage), critical=True)
                .add_extension(x509.ExtendedKeyUsage([x509.ObjectIdentifier(o) for o in ekus]), critical=False)
                .add_extension(x509.SubjectAlternativeName(names), critical=False)
                .add_extension(x509.CertificatePolicies([x509.PolicyInformation(x509.ObjectIdentifier(o), None) for o in leaf_policies(spec)]), critical=False)
            )
            if not spec.get("no_crl_dp"):
                builder = builder.add_extension(_crl_dp(f"{crl_base}{spec['issuer']}.crl"), critical=False)
            builder = (
                builder
                .add_extension(ski, critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.key.public_key()), critical=False)
            )
        else:
            builder = (
                builder
                .add_extension(x509.BasicConstraints(ca=True, path_length=None if kind == "root" else 0), critical=True)
                .add_extension(_key_usage(key_cert_sign=True, crl_sign=True), critical=True)
                .add_extension(x509.CertificatePolicies([x509.PolicyInformation(x509.ObjectIdentifier(ANY_POLICY), None)]), critical=False)
                .add_extension(ski, critical=False)
            )
            if issuer is not None:
                builder = (
                    builder
                    .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.key.public_key()), critical=False)
                    .add_extension(_crl_dp(f"{crl_base}{spec['issuer']}.crl"), critical=False)
                )
        if spec.get("signature_hash") not in (None, "SHA-512"):
            raise ValueError(f"{name}: signature_hash {spec['signature_hash']!r} is not known; only \"SHA-512\" is")
        sign_hash = hashes.SHA512() if spec.get("signature_hash") == "SHA-512" else hash_for(signing_key)
        cert = builder.sign(signing_key, sign_hash, ecdsa_deterministic=True)
        der = cert.public_bytes(serialization.Encoding.DER)
        chain = [der]
        up = issuer
        while up is not None and up.kind != "root":
            chain.append(up.der)
            up = pki.identities[up.issuer] if up.issuer else None
        ident = Identity(
            name=name, kind=kind, spec=spec, key=key, cert=cert, der=der, thumbprint=jws.thumbprint(der),
            x5c=[base64.b64encode(d).decode("ascii") for d in chain] if kind != "root" else [base64.b64encode(der).decode("ascii")],
            participant=spec.get("participant"), issuer=spec.get("issuer"), curve=spec["curve"],
        )
        pki.identities[name] = ident
        return ident

    root = make(world_pki["root"], "root", None)
    assert root.kind == "root"
    for spec in world_pki.get("extra_roots", []):  # decision 0054: one mock root for each mock state code
        make(spec, "root", None)
    for spec in [*world_pki["cas"], *world_pki.get("extra_cas", [])]:  # extra_cas: under the mock state roots (decision 0054)
        make(spec, "ca", pki.identities[spec["issuer"]])
    for spec in world_pki["leaves"]:
        make(spec, "leaf", pki.identities[spec["issuer"]])

    for crl_spec in world_pki["crls"]:
        name = crl_name(crl_spec)
        if name in pki.crls:
            raise ValueError(f"two CRL issues are named {name!r}")
        issuer = pki.identities[crl_spec["issuer"]]
        builder = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(issuer.cert.subject)
            .last_update(parse_time(crl_spec["this_update"]))
            .next_update(parse_time(crl_spec["next_update"]))
            .add_extension(x509.CRLNumber(crl_spec["number"]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.key.public_key()), critical=False)
        )
        for item in crl_spec["revoked"]:
            entry = x509.RevokedCertificateBuilder().serial_number(item["serial"]).revocation_date(parse_time(item["revoked_at"]))
            if "reason" in item:
                entry = entry.add_extension(x509.CRLReason(x509.ReasonFlags[item["reason"]] if item["reason"] in x509.ReasonFlags.__members__ else x509.ReasonFlags(item["reason"])), critical=False)
            if "invalidity_date" in item:
                entry = entry.add_extension(x509.InvalidityDate(parse_time(item["invalidity_date"])), critical=False)
            builder = builder.add_revoked_certificate(entry.build())
        pki.crls[name] = builder.sign(issuer.key, hash_for(issuer.key), ecdsa_deterministic=True)
    return pki
