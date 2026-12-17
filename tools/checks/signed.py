"""Shared by the schemas check: verify a stored claims file and its compact JWS through the test PKI."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from sbtools import certcheck, codes, jws
from sbtools.paths import vectors_dir
from sbtools.schemas import HEADER_SCHEMA, TYP_SCHEMAS, Schemas
from sbtools.world import load_world

from . import common


@dataclass
class Trust:
    anchors: list
    crls: list
    at: int
    eku_oid: str
    levels: dict


def load_trust(root: Path) -> Trust:
    world_path = vectors_dir(root) / "fixtures" / "world.json"
    if not world_path.is_file():
        raise common.UsageError(f"no test world: {world_path}")
    world = load_world(root)
    pki_dir = vectors_dir(root) / "pki"
    root_cert = pki_dir / f"TEST-ONLY-{world['pki']['root']['name']}.cert.pem"
    if not root_cert.is_file():
        raise common.UsageError(f"no test root certificate: {root_cert}; run make regen")
    # Only each CA's base CRL, the one named for the CA itself: the other issues (state-a-ca-116 and so on) belong to
    # the vectors that ask for them and never decide whether the examples and fixtures verify.
    ca_names = [world["pki"]["root"]["name"], *(c["name"] for c in world["pki"]["cas"])]
    crls = [certcheck.load_crl((pki_dir / f"TEST-ONLY-{n}.crl.pem").read_bytes()) for n in ca_names]
    return Trust([certcheck.load_certificate(root_cert.read_bytes())], crls, world["time"],
                 world["pki"]["message_signing_eku"], world["pki"]["levels"])


def check_pair(root: Path, schemas: Schemas, trust: Trust, typ: str, claims_path: Path, check: str,
               reasons: dict[str, str]) -> list[common.Finding]:
    """Findings for one <name>.claims.json and <name>.jws. reasons maps missing, invalid, signature, mismatch."""
    shown = common.rel(root, claims_path)
    jws_path = claims_path.with_name(claims_path.name.removesuffix(".claims.json") + ".jws")

    def finding(kind: str, message: str, path: Path = claims_path) -> common.Finding:
        return common.Finding(check, reasons[kind], common.rel(root, path), 1, message)

    if not jws_path.is_file():
        return [finding("missing", f"no {jws_path.name} beside the claims file")]
    try:
        claims = json.loads(claims_path.read_text(encoding="utf-8"))
        parsed = jws.parse(jws_path.read_text(encoding="ascii").strip())
    except (ValueError, UnicodeDecodeError) as e:
        return [finding("invalid", f"unreadable: {e}")]
    out = []
    if parsed.claims != claims:
        out.append(finding("mismatch", f"the payload of {jws_path.name} differs from the claims file"))
    rel = TYP_SCHEMAS.get(typ)
    if rel is None:
        out.append(finding("invalid", f"no claims schema for {typ}"))
    else:
        out += [finding("invalid", f"claims: {m}") for m in schemas.errors(rel, claims)]
    # An example or a fixture of the specification is written in V0, so it carries only the codes section 9 lists for V0.
    out += [finding("invalid", f"claims: {m}") for m in codes.violations(typ, claims, v0=True)]
    header_errors = schemas.errors(HEADER_SCHEMA, parsed.header)
    out += [finding("invalid", f"header: {m}", jws_path) for m in header_errors]
    if parsed.header.get("typ") != typ:
        out.append(finding("invalid", f"header typ is {parsed.header.get('typ')!r}, expected {typ!r}", jws_path))
    if not header_errors:
        out += _signature(parsed, claims, trust, finding, jws_path)
    return out


def _signature(parsed, claims, trust: Trust, finding, jws_path: Path) -> list[common.Finding]:
    import base64
    x5c = parsed.header["x5c"]
    try:
        thumb = jws.thumbprint(base64.b64decode(x5c[0], validate=True))
    except ValueError:
        return [finding("signature", "x5c[0] is not base64", jws_path)]
    if thumb != parsed.header["x5t#S256"]:
        return [finding("signature", "x5t#S256 is not the thumbprint of x5c[0]", jws_path)]
    result = certcheck.check_certificate(
        x5c, trust.at, trust.anchors, trust.crls, participant=str(claims.get("iss")), named_cas=None, min_level=None,
        eku_oid=trust.eku_oid, levels=trust.levels)
    if not result.ok:
        return [finding("signature", f"the certificate check fails: {result.reason}", jws_path)]
    if not jws.verify(parsed, result.path[0].public_key()):
        return [finding("signature", "the signature does not verify with the certificate in x5c", jws_path)]
    return []
