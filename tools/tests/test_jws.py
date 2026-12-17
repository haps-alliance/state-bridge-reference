"""Compact JWS, deterministic identifiers."""
from __future__ import annotations

import re
import uuid

import jwt
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from protocol_helpers import WORLD
from sbtools import jws, pki as pkimod
from sbtools.ids import det_uuid

SEED = WORLD["pki"]["seed"]
HEADER = {"alg": "ES256", "typ": "sb-test+jwt", "x5c": ["AAAA"], "x5t#S256": "x"}
CLAIMS = {"iss": "urn:sb:test:a", "text": "naïve ’quote’", "n": 3}


def test_det_uuid_shape():
    labels = [f"label-{i}" for i in range(40)]
    for label in labels:
        value = det_uuid(label)
        u = uuid.UUID(value)
        assert u.version == 4 and u.variant == uuid.RFC_4122
        assert value == value.lower() and re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", value)
        assert det_uuid(label) == value
    assert len({det_uuid(label) for label in labels}) == len(labels)


@pytest.mark.parametrize("curve,alg,size", [("P-256", "ES256", 64), ("P-384", "ES384", 96)])
def test_jws_raw_signature_cross_checked(curve, alg, size):
    key = pkimod.derive_key(SEED, "cross-check", curve)
    header = {**HEADER, "alg": alg}
    ours = jws.sign(header, CLAIMS, key)
    assert len(jws.b64url_decode(ours.split(".")[2])) == size  # raw r || s, never DER
    # PyJWT verifies ours ...
    decoded = jwt.decode(ours, key.public_key(), algorithms=[alg], options={"verify_exp": False, "verify_aud": False})
    assert decoded == CLAIMS
    # ... and ours verifies PyJWT's.
    theirs = jwt.encode(CLAIMS, key, algorithm=alg, headers={k: v for k, v in header.items() if k != "alg"})
    assert jws.verify(jws.parse(theirs), key.public_key())
    assert jws.verify(jws.parse(ours), key.public_key())


def test_jws_deterministic():
    key = pkimod.derive_key(SEED, "deterministic", "P-256")
    assert jws.sign(HEADER, CLAIMS, key) == jws.sign(HEADER, CLAIMS, key)


def test_jws_refuses_padding():
    assert jws.b64url_decode("YQ") == b"a"
    for bad in ("YQ==", "Y+Q", "Y/Q", "Y Q"):
        with pytest.raises(jws.JwsError):
            jws.b64url_decode(bad)


def test_jws_curve_mismatch():
    key384 = pkimod.derive_key(SEED, "mismatch", "P-384")
    # A signature made with a P-384 key over SHA-256, as raw r || s of 48 bytes each, under an ES256 header.
    from cryptography.hazmat.primitives.asymmetric import utils
    signing_input = (jws.b64url(jws.json_bytes(HEADER)) + "." + jws.b64url(jws.json_bytes(CLAIMS))).encode()
    r, s = utils.decode_dss_signature(key384.sign(signing_input, ec.ECDSA(hashes.SHA256())))
    token = signing_input.decode() + "." + jws.b64url(r.to_bytes(48, "big") + s.to_bytes(48, "big"))
    assert jws.parse(token).header["alg"] == "ES256"
    assert not jws.verify(jws.parse(token), key384.public_key())
    # The reverse: an ES384 header and a P-256 key.
    key256 = pkimod.derive_key(SEED, "mismatch", "P-256")
    ok = jws.sign({**HEADER, "alg": "ES384"}, CLAIMS, key256)
    assert not jws.verify(jws.parse(ok), key256.public_key())
    # Neither alg outside the allow-list.
    hs = jws.sign({**HEADER, "alg": "HS256"}, CLAIMS, key256)
    assert not jws.verify(jws.parse(hs), key256.public_key())


def test_jws_parse_refuses_bad_shapes():
    for bad in ("", "a.b", "a.b.c.d", "e30..AAAA", "bm90anNvbg.e30.AAAA", "W10.e30.AAAA", "/w.e30.AAAA"):
        with pytest.raises(jws.JwsError):
            jws.parse(bad)


def test_jws_round_trip_keeps_key_order_and_utf8():
    key = pkimod.derive_key(SEED, "order", "P-256")
    token = jws.sign(HEADER, CLAIMS, key)
    parsed = jws.parse(token)
    assert list(parsed.header) == list(HEADER) and parsed.claims == CLAIMS
    assert parsed.raw_payload == '{"iss":"urn:sb:test:a","text":"naïve ’quote’","n":3}'.encode()
    assert jws.verify(parsed, key.public_key())
    assert not jws.verify(jws.parse(token[:-3] + ("AAA" if token[-3:] != "AAA" else "BBB")), key.public_key())
