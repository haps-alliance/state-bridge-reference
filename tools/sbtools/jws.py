"""Compact JWS (RFC 7515) with ES256 and ES384, written over cryptography; no JOSE library."""
from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

_ALPHABET = re.compile(r"[A-Za-z0-9_-]*")
# alg -> (curve name of the key, hash)
_ALGS = {
    "ES256": ("secp256r1", hashes.SHA256),
    "ES384": ("secp384r1", hashes.SHA384),
}
_BY_CURVE = {"secp256r1": hashes.SHA256, "secp384r1": hashes.SHA384}


class JwsError(ValueError):
    """The text is not a compact JWS of the shape the protocol requires."""


@dataclass(frozen=True)
class Parsed:
    header: dict
    claims: dict
    signing_input: bytes
    signature: bytes
    raw_header: bytes
    raw_payload: bytes


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    """Decode unpadded base64url; padding and any character outside the alphabet are refused."""
    if not isinstance(text, str) or not _ALPHABET.fullmatch(text) or len(text) % 4 == 1:
        raise JwsError("not unpadded base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def json_bytes(obj: object) -> bytes:
    """The JSON of a header or payload: compact, UTF-8, keys in the order the source gives them."""
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _size(curve_name: str) -> int:
    return {"secp256r1": 32, "secp384r1": 48}[curve_name]


def json_bytes_with_duplicate(obj: dict, path: str, value: object) -> bytes:
    """The JSON of `obj` as `json_bytes` gives it, except that the member at the dotted `path` (a segment that is a decimal
    integer indexes a list) appears twice in its object: its own value first, then `value` (SB-5102). A test input only: a
    dict cannot hold the same name twice, so the bytes are written by hand."""
    dumps = lambda x: json.dumps(x, ensure_ascii=False, separators=(",", ":"))  # noqa: E731

    def walk(node, rest: list[str]) -> str:
        if not rest:
            return dumps(node)
        head, tail = rest[0], rest[1:]
        if isinstance(node, list):
            index = int(head)
            if not tail:
                raise ValueError(f"the path {path!r} ends at a list element, not at a member")
            return "[" + ",".join(walk(x, tail) if i == index else dumps(x) for i, x in enumerate(node)) + "]"
        if not isinstance(node, dict) or head not in node:
            raise ValueError(f"the path {path!r} names no member")
        members = []
        for k, v in node.items():
            if k != head:
                members.append(f"{dumps(k)}:{dumps(v)}")
            elif tail:
                members.append(f"{dumps(k)}:{walk(v, tail)}")
            else:
                members += [f"{dumps(k)}:{dumps(v)}", f"{dumps(k)}:{dumps(value)}"]
        return "{" + ",".join(members) + "}"

    return walk(obj, path.split(".")).encode("utf-8")


def sign(header: dict, claims: dict, key: ec.EllipticCurvePrivateKey, *, header_bytes: bytes | None = None,
         claims_bytes: bytes | None = None) -> str:
    """Sign deterministically (RFC 6979). The hash follows the key's curve; the signature is raw r || s. `header_bytes` and
    `claims_bytes` replace the JSON of the header and the claims when a test input needs bytes a dict cannot give."""
    curve = key.curve.name
    if curve not in _BY_CURVE:
        raise ValueError(f"unsupported curve {curve}")
    header_bytes = json_bytes(header) if header_bytes is None else header_bytes
    claims_bytes = json_bytes(claims) if claims_bytes is None else claims_bytes
    signing_input = (b64url(header_bytes) + "." + b64url(claims_bytes)).encode("ascii")
    der = key.sign(signing_input, ec.ECDSA(_BY_CURVE[curve](), deterministic_signing=True))
    r, s = utils.decode_dss_signature(der)
    size = _size(curve)
    return signing_input.decode("ascii") + "." + b64url(r.to_bytes(size, "big") + s.to_bytes(size, "big"))


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict:
    """SB-5102: one JSON object that holds a member name twice is refused, at any depth, not read with the last value."""
    names = [k for k, _ in pairs]
    if len(set(names)) != len(names):
        raise JwsError("a member name twice")
    return dict(pairs)


def _json_object(raw: bytes) -> dict:
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicates)
    except (UnicodeDecodeError, ValueError) as e:
        raise JwsError(f"not UTF-8 JSON: {e}") from e
    if not isinstance(value, dict):
        raise JwsError("not a JSON object")
    return value


def parse(compact: str) -> Parsed:
    """The message, or JwsError. A header or claims in which one JSON object holds a member name twice is not accepted, and
    nothing is read from it, its `jti` included (SB-5102)."""
    if not isinstance(compact, str):
        raise JwsError("not a string")
    parts = compact.split(".")
    if len(parts) != 3 or not all(parts):
        raise JwsError("not three base64url parts")
    raw_header = b64url_decode(parts[0])
    raw_payload = b64url_decode(parts[1])
    signature = b64url_decode(parts[2])
    return Parsed(
        header=_json_object(raw_header),
        claims=_json_object(raw_payload),
        signing_input=(parts[0] + "." + parts[1]).encode("ascii"),
        signature=signature,
        raw_header=raw_header,
        raw_payload=raw_payload,
    )


def verify(parsed: Parsed, public_key: object) -> bool:
    """ES256 needs a P-256 key, ES384 a P-384 key; anything else is False."""
    alg = parsed.header.get("alg")
    if alg not in _ALGS or not isinstance(public_key, ec.EllipticCurvePublicKey):
        return False
    curve_name, hash_cls = _ALGS[alg]
    if public_key.curve.name != curve_name:
        return False
    size = (public_key.key_size + 7) // 8
    if len(parsed.signature) != 2 * size:
        return False
    r = int.from_bytes(parsed.signature[:size], "big")
    s = int.from_bytes(parsed.signature[size:], "big")
    try:
        public_key.verify(utils.encode_dss_signature(r, s), parsed.signing_input, ec.ECDSA(hash_cls()))
    except (InvalidSignature, ValueError):
        return False
    return True


def thumbprint(cert_der: bytes) -> str:
    """x5t#S256: the unpadded base64url SHA-256 of the certificate's DER."""
    return b64url(hashlib.sha256(cert_der).digest())
