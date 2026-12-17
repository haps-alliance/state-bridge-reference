"""The errors suite's verifier (sbtools/verifier/faults.py), against statements of the requirements written here.

Each test reads vectors of TV-ERR by ID, with a fragment of the title as a guard against renumbering, runs the verifier
and compares with what section 9 says. The expected values below are written from SB-0907 and SB-0931 to SB-0936, not
from the vectors' own expected outcomes.
"""
from __future__ import annotations

import copy
import hashlib
import json

from conftest import REPO
from protocol_helpers import VREL
from sbtools import jws
from sbtools.verifier import compute, faults, held as held_mod

SUITE = REPO / VREL / "suites" / "err"
A = "urn:sb:test:authority-a"


def vec(n: int, fragment: str) -> dict:
    v = json.loads((SUITE / f"TV-ERR-{n:03d}.json").read_text(encoding="utf-8"))
    assert fragment in v["title"], f"TV-ERR-{n:03d} is {v['title']!r}"
    return v


def out(n: int, fragment: str) -> dict:
    return compute(vec(n, fragment), REPO)


def test_checked_as_a_query():
    # SB-0934: a fault report is checked as a query up to its signature: gate 1 size and rate, gate 2 format, version,
    # audience, time and replay, gate 3 for an OIS, gate 4 the certificate, gate 5 the signature. Each refusal is unsigned.
    table = [
        (1, "over 256 kB", 413, "request-too-large", 1),
        (2, "over the per-address rate", 429, "rate-limited", 1),
        (3, "another typ", 400, "malformed", 2),
        (5, "does not know", 400, "unsupported-version", 2),
        (6, "another OIS", 401, "unauthenticated", 2),
        (7, "31 s before", 401, "clock-skew", 2),
        (8, "a replay", 401, "unauthenticated", 2),
        (9, "on no list", 401, "unauthenticated", 3),
        (10, "expired certificate", 401, "unauthenticated", 4),
        (11, "does not verify is", 401, "unauthenticated", 5),
        (12, "not gate 5", 401, "unauthenticated", 2),
        (17, "data client whose signature", 401, "unauthenticated", 5),
    ]
    for n, fragment, status, code, gate in table:
        got = out(n, fragment)
        assert got["outcome"] == "refused" and got["signed"] is False, (n, got)
        assert (got["status"], got["code"], got["gate"]) == (status, code, gate), (n, got)
    assert out(5, "does not know")["versions"] == [{"core": "0.0"}]
    assert out(7, "31 s before")["time"] == 1793628000
    # Gate 3 is for an OIS only: a client accepts a report from an OIS that no list names.
    assert out(16, "from an OIS to a data client")["outcome"] == "accepted"


def test_one_a_minute():
    # SB-0935: less than a minute after the last accepted report from the sender is a 429, unsigned, with a Retry-After.
    refused = out(13, "59 s after")
    assert (refused["outcome"], refused["status"], refused["code"], refused["signed"], refused["retry_after"]) == (
        "refused", 429, "rate-limited", False, True)
    assert out(14, "60 s after")["status"] == 202
    # The limit is per sender: a report 1 s after another sender's is accepted; 1 s after its own, refused.
    v = vec(13, "59 s after")
    v["context"]["last_fault_report"] = {"urn:sb:test:client-w": v["time"] - 1}
    assert compute(v, REPO)["outcome"] == "accepted"
    v["context"]["last_fault_report"] = {"urn:sb:test:client-v": v["time"] - 1}
    assert compute(v, REPO)["outcome"] == "refused"


def test_receipt_bound():
    # SB-0936: 202 and a receipt from the receiver to the sender, bound to the report by its jti and the SHA-256 of its
    # compact JWS (not of its claims), valid against the receipt schema.
    for n, fragment, receiver, sender in [(15, "valid fault report to an OIS", "urn:sb:test:ois-x", "urn:sb:test:client-v"),
                                          (16, "from an OIS to a data client", "urn:sb:test:client-v", "urn:sb:test:ois-x")]:
        v = vec(n, fragment)
        got = compute(v, REPO)
        body = v["input"]["body"]
        sha = jws.b64url(hashlib.sha256(body.encode("ascii")).digest())
        sha_of_claims = jws.b64url(hashlib.sha256(json.dumps(jws.parse(body).claims).encode()).digest())
        assert sha != sha_of_claims
        assert got["status"] == 202
        assert got["receipt"] == {"iss": receiver, "aud": sender, "request": {"jti": jws.parse(body).claims["jti"], "sha256": sha}}
        h = held_mod.load(v, REPO)
        assert faults.receipt_claims(v, h, jws.parse(body))["request"]["sha256"] == sha


def test_relied_on_in_each_signed_error():
    # SB-0907: each of the eight codes section 9 signs carries relied_on, the four keys of SB-0682.
    keys = {"authority_statements", "client_lists", "revocation_lists", "crls"}
    seen = {}
    for n, fragment, code in [(18, "too-complex", "too-complex"), (19, "crossing polygon edges", "malformed"),
                              (20, "credential-invalid", "credential-invalid"), (21, "scope-not-granted", "scope-not-granted"),
                              (22, "area-outside-scope", "area-outside-scope"), (23, "ois-not-authorized", "ois-not-authorized"),
                              (24, "ois-blocked", "ois-blocked"), (25, "unsupported-version", "unsupported-version")]:
        got = out(n, fragment)
        assert got["outcome"] == "refused" and got["signed"] is True and got["code"] == code, (n, got)
        assert set(got.get("relied_on", {})) == keys, (n, got)
        assert {"issuer": A, "seq": 12} in got["relied_on"]["client_lists"] or n >= 23, (n, got)
        assert any(c["number"] == 3 for c in got["relied_on"]["crls"]), (n, got)  # the root's CRL, on every path
        seen[code] = got["relied_on"]
    assert len(seen) == 8
    # Gate 6 comes before any authorization is read: no statement, no revocation list (SB-0682).
    for code in ("too-complex", "malformed"):
        assert seen[code]["authority_statements"] == [] and seen[code]["revocation_lists"] == []
    # After gate 7 the statement of the credential's authority is among them.
    assert seen["scope-not-granted"]["authority_statements"] == [{"issuer": A, "seq": 7}]
