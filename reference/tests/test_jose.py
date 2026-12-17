"""The signed envelope: format, thumbprint, signature, and what a header may not carry."""

import base64
import json

import pytest
from conftest import base_header, fixture_text, forge, keys_of

from sbref import jose

LIST = "fixtures/lists/authority-a-clients-12.jws"
STATEMENT = "fixtures/lists/state-a-statement-7.jws"
OIS_X = "urn:sb:test:ois-x"


def _own(header: dict, claims: dict | None = None) -> str:
    """An object signed by OIS X with exactly this header."""
    key, _ = keys_of(OIS_X)
    return forge(header, claims if claims is not None else {"a": 1}, key)


def _good_header() -> dict:
    _, x5c = keys_of(OIS_X)
    return base_header("sb-problem+jwt", x5c)


def test_real_list_parses_and_verifies() -> None:
    signed = jose.parse(fixture_text(LIST))
    assert signed.header["typ"] == "sb-list+jwt"
    assert jose.alg_allowed(signed)
    assert jose.thumbprint_ok(signed)
    assert jose.signature_ok(signed)


def test_tampered_payload_fails_signature() -> None:
    signed = jose.parse(fixture_text(LIST))
    claims = dict(signed.claims, seq=signed.claims["seq"] + 1)
    head, _, sig = signed.raw.split(".")
    body = jose.b64url_encode(json.dumps(claims, separators=(",", ":")).encode())
    assert jose.signature_ok(jose.parse(f"{head}.{body}.{sig}")) is False


@pytest.mark.parametrize("member", ["crit", "b64", "jku", "jwk", "x5u"])
def test_forbidden_headers(member: str) -> None:
    header = dict(_good_header(), **{member: "x" if member != "crit" else ["exp"]})
    with pytest.raises(jose.Malformed) as caught:
        jose.parse(_own(header))
    assert caught.value.part == "forbidden-header"


def test_forbidden_list_is_the_five() -> None:
    assert set(jose.FORBIDDEN_HEADERS) == {"crit", "b64", "jku", "jwk", "x5u"}


def _without(header: dict, member: str) -> dict:
    return {k: v for k, v in header.items() if k != member}


@pytest.mark.parametrize(
    ("change", "part"),
    [
        (lambda h: _without(h, "x5c"), "x5c"),
        (lambda h: dict(h, x5c=[]), "x5c"),
        (lambda h: dict(h, x5c=["AB-_"]), "x5c"),
        (lambda h: dict(h, x5c="not-a-list"), "x5c"),
        (lambda h: _without(h, "x5t#S256"), "x5t"),
        (lambda h: dict(h, **{"x5t#S256": h["x5t#S256"] + "="}), "x5t"),
        (lambda h: dict(h, **{"x5t#S256": jose.b64url_encode(b"\x01" * 31)}), "x5t"),
    ],
)
def test_x5c_and_x5t_format(change, part: str) -> None:
    with pytest.raises(jose.Malformed) as caught:
        jose.parse(_own(change(_good_header())))
    assert caught.value.part == part


def test_thumbprint_of_another_certificate() -> None:
    _, x5c = keys_of(OIS_X)
    header = dict(_good_header(), **{"x5t#S256": jose.sha256_b64url(x5c[1])})
    signed = jose.parse(_own(header))
    assert jose.thumbprint_ok(signed) is False
    assert jose.signature_ok(signed) is True


@pytest.mark.parametrize("alg", ["RS256", "none"])
def test_alg_outside_allow_list(alg: str) -> None:
    signed = jose.parse(_own(dict(_good_header(), alg=alg)))
    assert jose.alg_allowed(signed) is False
    assert jose.signature_ok(signed) is False


def test_es384_round_trip() -> None:
    key, x5c = keys_of("urn:sb:test:ois-y")
    signed = jose.parse(jose.sign({"a": 1}, "sb-problem+jwt", key, x5c))
    assert signed.header["alg"] == "ES384"
    assert jose.signature_ok(signed)
    assert len(signed.signature) == 96


def test_es256_round_trip() -> None:
    key, x5c = keys_of(OIS_X)
    signed = jose.parse(jose.sign({"a": 1}, "sb-problem+jwt", key, x5c))
    assert signed.header["alg"] == "ES256"
    assert jose.signature_ok(signed) and len(signed.signature) == 64


def test_alg_and_curve_must_agree() -> None:
    key, x5c = keys_of("urn:sb:test:ois-y")
    signed = jose.parse(forge(base_header("sb-problem+jwt", x5c, alg="ES256"), {"a": 1}, key))
    assert jose.signature_ok(signed) is False


def test_sign_header_shape() -> None:
    key, x5c = keys_of(OIS_X)
    signed = jose.parse(jose.sign({"a": 1}, "sb-problem+jwt", key, x5c))
    assert list(signed.header) == ["alg", "typ", "x5c", "x5t#S256"]
    assert base64.b64decode(signed.header["x5c"][0], validate=True) == x5c[0]
    assert "=" not in signed.header["x5t#S256"]
    assert jose.thumbprint_ok(signed)


def test_hash_claim_of_the_boundary_map() -> None:
    pins = jose.parse(fixture_text(STATEMENT)).claims["boundary_maps"]
    pinned = next(p["sha256"] for p in pins if p["version"] == "bm-1")
    from conftest import VECTORS

    assert jose.sha256_b64url((VECTORS / "fixtures" / "boundary-maps" / "bm-1.json").read_bytes()) == pinned


@pytest.mark.parametrize("raw", ["a.b", "YQ.YQ.YQ.YQ", "YQ..YQ", "YQ=.YQ.YQ", "YQ.YQ.Y", ""])
def test_compact_form(raw: str) -> None:
    with pytest.raises(jose.Malformed) as caught:
        jose.parse(raw)
    assert caught.value.part == "compact"


def test_header_and_claims_must_be_objects() -> None:
    head = jose.b64url_encode(b"[1]")
    with pytest.raises(jose.Malformed) as caught:
        jose.parse(f"{head}.YQ.YQ")
    assert caught.value.part == "header"
    key, _ = keys_of(OIS_X)
    good = _own(_good_header())
    with pytest.raises(jose.Malformed) as caught:
        jose.parse(good.split(".")[0] + "." + jose.b64url_encode(b"[1]") + ".YQ")
    assert caught.value.part == "claims"


def test_b64url_decode_strictness() -> None:
    assert jose.b64url_decode(jose.b64url_encode(b"\xff\xfe")) == b"\xff\xfe"
    for bad in ("YQ==", "a+b", "a/b", "Y", "a b"):
        with pytest.raises(ValueError):
            jose.b64url_decode(bad)


def _compact_from_text(header_text: str, claims_text: str) -> str:
    """A compact JWS from the exact JSON texts, a signature of the right form but no value: `parse` verifies none."""
    return ".".join(
        [jose.b64url_encode(header_text.encode()), jose.b64url_encode(claims_text.encode()), jose.b64url_encode(b"\0" * 64)]
    )


def test_duplicate_member_is_malformed() -> None:
    """SB-5102: a member name twice in one JSON object of the header or of the claims, at any depth, makes the
    object malformed, the two values equal or not."""
    good = json.dumps(_good_header(), separators=(",", ":"))
    twice_in_header = good.replace('"alg":"ES256"', '"alg":"ES256","alg":"ES256"')
    assert twice_in_header != good
    with pytest.raises(jose.Malformed) as caught:
        jose.parse(_compact_from_text(twice_in_header, '{"a":1}'))
    assert caught.value.part == "header"
    with pytest.raises(jose.Malformed) as caught:
        jose.parse(_compact_from_text(good, '{"a":1,"a":2}'))  # the top level of the claims
    assert caught.value.part == "claims"
    with pytest.raises(jose.Malformed):
        jose.parse(_compact_from_text(good, '{"query":{"x":[{"b":1,"b":1}]}}'))  # a level down, inside a list
    assert jose.parse(_compact_from_text(good, '{"a":{"b":1},"c":{"b":2}}')).claims == {"a": {"b": 1}, "c": {"b": 2}}


def test_nothing_is_read_from_an_object_with_a_member_twice() -> None:
    """SB-5102: not even its `jti`, which the receiver of a response reads to name a fault report (SB-0933)."""
    from sbref import responses

    good = json.dumps(_good_header(), separators=(",", ":"))
    jti = "3ccb0fb0-2c93-4fcb-b25c-640d67281b41"
    once = _compact_from_text(good, json.dumps({"jti": jti}))
    twice = _compact_from_text(good, '{"jti":"' + jti + '","iss":"a","iss":"b"}')
    assert responses.readable_jti(once.encode()) == jti
    assert responses.readable_jti(twice.encode()) is None


def test_x5c_is_padded_standard_base64() -> None:
    """SB-0134 and the header schema: each `x5c` entry is standard base64 with its padding; the unpadded form of the
    same certificate is not a header, by the schema and by `parse` alike."""
    from sbref import schemas

    _, x5c = keys_of(OIS_X)
    padded = [base64.b64encode(der).decode() for der in x5c]
    assert any(entry.endswith("=") for entry in padded)  # a certificate whose encoding needs padding
    header = _good_header()
    assert schemas.errors("common/jws-header.json", header) == [] and jose.parse(_own(header)).x5c == x5c
    stripped = dict(header, x5c=[entry.rstrip("=") for entry in padded])
    assert schemas.errors("common/jws-header.json", stripped) != []
    with pytest.raises(jose.Malformed) as caught:
        jose.parse(_own(stripped))
    assert caught.value.part == "x5c"
    urlsafe = dict(header, x5c=[entry.replace("+", "-").replace("/", "_") for entry in padded])
    if urlsafe["x5c"] != padded:
        assert schemas.errors("common/jws-header.json", urlsafe) != []
