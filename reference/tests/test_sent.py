"""What the implementation sends: form, signature, schema and code."""

import json
import uuid

from conftest import fixture_text, keys_of

from sbref import jose
from sbref.conformance.sent import violations

OIS_X = "urn:sb:test:ois-x"


def _problem(code: str, status: int, extra: dict | None = None) -> str:
    claims = {
        "iss": OIS_X,
        "aud": "urn:sb:test:client-v",
        "iat": 1793628000,
        "jti": str(uuid.uuid4()),
        "sb_ver": {"core": "0.0"},
        "request": {"jti": str(uuid.uuid4()), "sha256": jose.sha256_b64url(b"x")},
        "problem": {"type": f"urn:sb:problem:{code}", "status": status, **(extra or {})},
    }
    key, x5c = keys_of(OIS_X)
    return jose.sign(claims, "sb-problem+jwt", key, x5c)


def test_a_fixture_message_is_clean() -> None:
    assert violations(fixture_text("fixtures/lists/authority-a-clients-12.jws")) == []


def test_foreign_code() -> None:
    bad = violations(_problem("quota-exhausted", 403))
    assert bad and any("quota-exhausted" in line for line in bad)
    assert violations(_problem("rate-limited", 429)) == []
    assert violations(_problem("scope-not-granted", 403)) == []


def test_foreign_sub_reason_in_a_rejection() -> None:
    rejected = [{"index": 0, "reason": "mystery"}]
    bad = violations(_problem("credential-invalid", 403, {"rejected": rejected}))
    assert any("mystery" in line for line in bad)
    rejected = [{"index": 0, "reason": "revoked"}]
    assert violations(_problem("credential-invalid", 403, {"rejected": rejected})) == []


def test_later_minor_may_use_other_codes() -> None:
    text = _problem("quota-exhausted", 403)
    signed = jose.parse(text)
    claims = dict(signed.claims, sb_ver={"core": "0.1"})
    key, x5c = keys_of(OIS_X)
    assert violations(jose.sign(claims, "sb-problem+jwt", key, x5c)) == []


def test_bad_signature() -> None:
    head, body, sig = fixture_text("fixtures/lists/authority-a-clients-12.jws").split(".")
    flipped = ("A" if sig[0] != "A" else "B") + sig[1:]
    assert any("signature" in line for line in violations(f"{head}.{body}.{flipped}"))


def test_not_a_jws() -> None:
    assert violations("hello")


def test_unsigned_problem() -> None:
    good = {"type": "urn:sb:problem:rate-limited", "status": 429, "title": "Too many requests"}
    assert violations(json.dumps(good).encode()) == []
    assert violations(json.dumps(dict(good, extra="x")).encode())
    foreign = {"type": "urn:sb:problem:quota-exhausted", "status": 429, "title": "x"}
    assert any("quota-exhausted" in line for line in violations(json.dumps(foreign).encode()))
    assert violations(b"not json")
