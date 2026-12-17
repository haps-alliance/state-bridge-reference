"""The signed envelope of section 1: a compact JWS whose payload is a set of claims. Format only."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

ALGS: tuple[str, ...] = ("ES256", "ES384")  # SB-0132, SB-0133
FORBIDDEN_HEADERS: tuple[str, ...] = ("crit", "b64", "jku", "jwk", "x5u")  # SB-0138

_B64URL = re.compile(r"[A-Za-z0-9_-]*")
_CURVE_OF_ALG = {"ES256": ec.SECP256R1, "ES384": ec.SECP384R1}
_HASH_OF_ALG = {"ES256": hashes.SHA256, "ES384": hashes.SHA384}
_SIZE_OF_ALG = {"ES256": 32, "ES384": 48}


class Malformed(ValueError):
    """The object cannot be read as a signed object (decision 0048: format before meaning)."""

    def __init__(self, part: str, message: str = "") -> None:
        super().__init__(f"{part}: {message}" if message else part)
        self.part = part


@dataclass(frozen=True)
class Signed:
    """A signed object taken apart, nothing judged."""

    raw: str
    header: dict
    claims: dict
    signing_input: bytes
    signature: bytes
    x5c: tuple[bytes, ...]


def b64url_encode(data: bytes) -> str:
    """SB-0136: unpadded base64url."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    """SB-0136: decode unpadded base64url; padding, a foreign character or an impossible length is an error."""
    if not _B64URL.fullmatch(text):
        raise ValueError("not unpadded base64url")
    if len(text) % 4 == 1:
        raise ValueError("impossible base64url length")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sha256_b64url(data: bytes) -> str:
    """SB-0143: the unpadded base64url of the SHA-256 of the exact bytes."""
    return b64url_encode(hashlib.sha256(data).digest())


def _no_member_twice(pairs: list[tuple[str, object]]) -> dict:
    """SB-5102: one JSON object that holds the same member name twice is refused, at any depth, whatever its two
    values; nothing is chosen between them."""
    names = [name for name, _value in pairs]
    if len(set(names)) != len(names):
        raise ValueError("a member name twice")
    return dict(pairs)


def load_json(data: bytes) -> object:
    """SB-5102: read UTF-8 bytes as JSON, refusing a member name twice in any object; raises ValueError."""
    return json.loads(data.decode("utf-8"), object_pairs_hook=_no_member_twice)


def _json_object(data: bytes, part: str) -> dict:
    """Read UTF-8 bytes as a JSON object, or refuse as the named part: as it is read, before any other check of its
    content, a member name twice makes it malformed (SB-5102)."""
    try:
        value = load_json(data)
    except (UnicodeDecodeError, ValueError) as exc:
        raise Malformed(part, "not UTF-8 JSON, or a member name twice") from exc
    if not isinstance(value, dict):
        raise Malformed(part, "not a JSON object")
    return value


def _compact_parts(raw: str) -> tuple[str, str, str]:
    """SB-0129: split a compact JWS into three non-empty base64url parts."""
    parts = raw.split(".") if isinstance(raw, str) else []
    if len(parts) != 3 or not all(parts):
        raise Malformed("compact", "not three non-empty parts")
    for part in parts:
        try:
            b64url_decode(part)
        except ValueError as exc:
            raise Malformed("compact", "a part is not unpadded base64url") from exc
    return parts[0], parts[1], parts[2]


def _x5c_of(header: dict) -> tuple[bytes, ...]:
    """SB-5101, SB-0134: the certificates of x5c, standard base64 each."""
    value = header.get("x5c")
    if not isinstance(value, list) or not value or not all(isinstance(item, str) for item in value):
        raise Malformed("x5c", "missing, or not a non-empty list of strings")
    try:
        ders = tuple(base64.b64decode(item, validate=True) for item in value)
    except (binascii.Error, ValueError) as exc:
        raise Malformed("x5c", "an entry is not standard base64") from exc
    if not all(ders):
        raise Malformed("x5c", "an entry is empty")
    return ders


def _check_x5t(header: dict) -> None:
    """SB-5101, SB-0136: x5t#S256 is the unpadded base64url of 32 bytes."""
    value = header.get("x5t#S256")
    if not isinstance(value, str):
        raise Malformed("x5t", "missing, or not a string")
    try:
        digest = b64url_decode(value)
    except ValueError as exc:
        raise Malformed("x5t", "not unpadded base64url") from exc
    if len(digest) != 32 or b64url_encode(digest) != value:
        raise Malformed("x5t", "not the encoding of 32 bytes")


def parse(raw: str) -> Signed:
    """SB-0138, SB-5101: take a compact JWS apart, refusing a malformed one in the order of decision 0048."""
    head, body, sig = _compact_parts(raw)
    header = _json_object(b64url_decode(head), "header")
    if any(member in header for member in FORBIDDEN_HEADERS):
        raise Malformed("forbidden-header", "a member that SB-0138 forbids")
    x5c = _x5c_of(header)
    _check_x5t(header)
    claims = _json_object(b64url_decode(body), "claims")
    return Signed(raw, header, claims, f"{head}.{body}".encode("ascii"), b64url_decode(sig), x5c)


def alg_allowed(signed: Signed) -> bool:
    """SB-0133: the header's alg is on V0's allow-list."""
    return signed.header.get("alg") in ALGS


def thumbprint_ok(signed: Signed) -> bool:
    """SB-0137: x5t#S256 is the thumbprint of the first certificate of x5c."""
    return signed.header.get("x5t#S256") == sha256_b64url(signed.x5c[0])


def _public_key_of(signed: Signed, alg: str) -> ec.EllipticCurvePublicKey:
    """The key of the first certificate, when it is an elliptic-curve key on the curve the alg names."""
    key = x509.load_der_x509_certificate(signed.x5c[0]).public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, _CURVE_OF_ALG[alg]):
        raise ValueError("key does not fit the alg")
    return key


def signature_ok(signed: Signed) -> bool:
    """SB-0132, SB-0133: the signature verifies under the key of x5c[0] with the header's alg."""
    alg = signed.header.get("alg")
    if alg not in ALGS:
        return False
    try:
        key = _public_key_of(signed, alg)
        size = _SIZE_OF_ALG[alg]
        if len(signed.signature) != 2 * size:
            return False
        r = int.from_bytes(signed.signature[:size], "big")
        s = int.from_bytes(signed.signature[size:], "big")
        key.verify(encode_dss_signature(r, s), signed.signing_input, ec.ECDSA(_HASH_OF_ALG[alg]()))
    except Exception:  # any failure to read or verify is a failed signature
        return False
    return True


def _compact_json(value: dict) -> bytes:
    """SB-0129: compact separators, UTF-8."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign(claims: dict, typ: str, key: ec.EllipticCurvePrivateKey, x5c: Sequence[bytes]) -> str:
    """SB-0129 to SB-0136: sign claims as a compact JWS with the header of section 1."""
    if isinstance(key.curve, ec.SECP256R1):
        alg = "ES256"
    elif isinstance(key.curve, ec.SECP384R1):
        alg = "ES384"
    else:
        raise ValueError("only P-256 and P-384 keys sign")
    header = {
        "alg": alg,
        "typ": typ,
        "x5c": [base64.b64encode(der).decode("ascii") for der in x5c],
        "x5t#S256": sha256_b64url(x5c[0]),
    }
    signing_input = f"{b64url_encode(_compact_json(header))}.{b64url_encode(_compact_json(claims))}"
    r, s = decode_dss_signature(key.sign(signing_input.encode("ascii"), ec.ECDSA(_HASH_OF_ALG[alg]())))
    size = _SIZE_OF_ALG[alg]
    signature = r.to_bytes(size, "big") + s.to_bytes(size, "big")
    return f"{signing_input}.{b64url_encode(signature)}"
