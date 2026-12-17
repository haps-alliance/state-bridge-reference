"""The identity suite (TV-PKI), against statements of the requirements written here.

Each test reads vectors of TV-PKI by ID, with a fragment of the title as a guard against renumbering, runs the
verifier and compares with what sections 2, 5, 6 and 10 say. The expected values below are written from those
sections, not from the vectors' own expected outcomes.

Each test names the mutation that must turn it red. A mutation lies in this file: it is a monkeypatch of one module
attribute, applied for the run when the environment variable SB_MUTATE names it, never an edit of a shared file:

    SB_MUTATE=usage-ok PYTHONDONTWRITEBYTECODE=1 pytest tools/tests/test_pki_suite.py::test_profile_usage_is_refused
"""
from __future__ import annotations

import json
import os

import pytest

from conftest import REPO
from protocol_helpers import VREL
from sbtools import certcheck
from sbtools.verifier import compute, held as held_module, lists

SUITE = REPO / VREL / "suites" / "pki"
PKI = REPO / VREL / "pki"
CLIENT_V_SERIAL = 203


def vec(n: int, fragment: str) -> dict:
    v = json.loads((SUITE / f"TV-PKI-{n:03d}.json").read_text(encoding="utf-8"))
    assert fragment in v["title"], f"TV-PKI-{n:03d} is {v['title']!r}"
    return v


def out(n: int, fragment: str) -> dict:
    return compute(vec(n, fragment), REPO)


def refusal(n: int, fragment: str, status: int, code: str, signed: bool, **where) -> dict:
    """A refusal at a gate or a step; where is gate=n or step=n."""
    got = out(n, fragment)
    assert got["outcome"] == "refused", got
    assert (got["status"], got["code"], got["signed"]) == (status, code, signed), got
    for key, value in where.items():
        assert got[key] == value, got
    return got


def unauthenticated(n: int, fragment: str, gate: int) -> dict:
    return refusal(n, fragment, 401, "unauthenticated", False, gate=gate)


def accepted(n: int, fragment: str) -> dict:
    got = out(n, fragment)
    assert got["outcome"] == "accepted" and got["status"] == 200, got
    return got


# ---- mutations ---------------------------------------------------------------------------------------------------

def _excusing(serials: set[int]):
    """check_certificate with the given serial numbers struck from every CRL."""
    original = certcheck.check_certificate

    def wrapped(x5c, at, anchors, crls, **kw):
        return original(x5c, at, anchors, [certcheck.ExcusingCrl(c, serials) for c in crls], **kw)
    return wrapped


def _with_known_cas(mp):
    """A receiver that completes a short x5c from the CAs it happens to know."""
    original = certcheck._build_path
    known = [certcheck.load_certificate((PKI / f"TEST-ONLY-{n}.cert.pem").read_bytes()) for n in ("state-a-ca", "trial-ca")]
    mp.setattr(certcheck, "_build_path", lambda chain, anchors: original([*chain, *known], anchors))


def _pin_serial(mp):
    """A receiver that holds a participant to one key: only serial 203 of Client V passes."""
    original = certcheck.check_certificate

    def wrapped(x5c, at, anchors, crls, **kw):
        result = original(x5c, at, anchors, crls, **kw)
        if result.ok and kw.get("participant") == "urn:sb:test:client-v" and result.path[0].serial_number != CLIENT_V_SERIAL:
            return certcheck.CertResult(False, "participant", result.path, result.crls_used)
        return result
    mp.setattr(certcheck, "check_certificate", wrapped)


def _all_anchors(mp):
    """A receiver that counts any configured anchor for an ID under the assigner test."""
    mp.setattr(held_module.Held, "anchors_for", lambda self, participant: self.anchors + [a for st in self.states for a in st.anchors])


def _never_excuse(mp):
    mp.setattr(certcheck, "excused_check", lambda result, first_verified, rerun: result)


def _date_not_compared(mp):
    """An excuse that needs a record and a date on every entry, but does not compare them."""
    def excused(result, first_verified, rerun):
        if result.reason != "revoked" or first_verified is None or any(e["invalidity_date"] is None for e in result.revoked):
            return result
        serials = {}
        for e in result.revoked:
            serials.setdefault(e["issuer"], set()).add(e["serial"])
        return rerun(lambda crls: [certcheck.ExcusingCrl(c, serials[c.issuer.rfc4514_string()]) if c.issuer.rfc4514_string() in serials else c
                                   for c in crls])
    mp.setattr(certcheck, "excused_check", excused)


def _record_not_needed(mp):
    original = held_module.Held.first_verified
    mp.setattr(held_module.Held, "first_verified", lambda self, compact: original(self, compact) if original(self, compact) is not None else 0)


def _no_date_is_far_future(mp):
    original = certcheck.excused_check

    def excused(result, first_verified, rerun):
        for e in result.revoked:
            if e["invalidity_date"] is None:
                e["invalidity_date"] = 10 ** 12
        return original(result, first_verified, rerun)
    mp.setattr(certcheck, "excused_check", excused)


def _match_by_jti(mp):
    def first_verified(self, compact):
        from sbtools import jws
        jti = jws.parse(compact).claims["jti"]
        times = [r["first_verified"] for r in self.context.get("verified_authorizations", [])
                 if jws.parse(r["authorization"]).claims["jti"] == jti]
        return min(times) if times else None
    mp.setattr(held_module.Held, "first_verified", first_verified)


def _list_no_date_ok(mp):
    def over_time(held, signer, fetched_at):
        if signer.expired:
            return "signer-expired"
        for r in signer.revoked:
            if r.invalidity is not None and (fetched_at is None or fetched_at >= r.invalidity):
                return "signer-revoked"
        return None
    mp.setattr(lists, "_signer_over_time", over_time)


MUTATIONS = {
    "path-from-known-cas": _with_known_cas,
    "usage-ok": lambda mp: mp.setattr(certcheck, "_usage_ok", lambda leaf, eku: True),
    "participant-ok": lambda mp: mp.setattr(certcheck, "_participant_ok", lambda leaf, participant: True),
    "ignore-hold": lambda mp: mp.setattr(certcheck, "check_certificate", _excusing({211})),
    "table-7a-adds-sha512": lambda mp: mp.setattr(
        certcheck, "TABLE_7A", certcheck.TABLE_7A | {certcheck.SignatureAlgorithmOID.ECDSA_WITH_SHA512}),
    "leaf-key-ok": lambda mp: mp.setattr(certcheck, "_leaf_key_ok", lambda key: True),
    "pin-the-key": _pin_serial,
    "any-anchor": _all_anchors,
    "ignore-root-crl": lambda mp: mp.setattr(certcheck, "check_certificate", _excusing({2})),
    "grace-unbounded": lambda mp: mp.setattr(certcheck, "CRL_GRACE_S", 10 ** 9),
    "grace-zero": lambda mp: mp.setattr(certcheck, "CRL_GRACE_S", 0),
    "never-excuse": _never_excuse,
    "date-not-compared": _date_not_compared,
    "record-not-needed": _record_not_needed,
    "no-date-is-far-future": _no_date_is_far_future,
    "match-by-jti": _match_by_jti,
    "list-always-kept": lambda mp: mp.setattr(lists, "_signer_over_time", lambda held, signer, fetched_at: None),
    "list-no-date-ok": _list_no_date_ok,
}


@pytest.fixture(autouse=True)
def mutation(monkeypatch):
    name = os.environ.get("SB_MUTATE")
    if name:
        MUTATIONS[name](monkeypatch)


# ---- the tests ---------------------------------------------------------------------------------------------------

def test_path_comes_from_x5c_alone():
    """SB-0240: a leaf alone has no path to an anchor, for a request, an answer and a check-in.
    Mutation path-from-known-cas: the receiver completes the path from the CAs it knows; TV-PKI-001 is then accepted."""
    unauthenticated(1, "only its own certificate", 4)
    assert out(2, "only OIS X’s certificate") == {"outcome": "discarded", "fault_report": "signature-invalid"}
    refusal(3, "only OIS X’s certificate", 401, "unauthenticated", False, step=3)


def test_profile_usage_is_refused():
    """SB-0244: a CA, an extra key usage or an extra extended key usage fails the check.
    Mutation usage-ok: the usage check passes everything; TV-PKI-004 to 006 are then accepted."""
    unauthenticated(4, "is a CA", 4)
    unauthenticated(5, "key usage besides", 4)
    unauthenticated(6, "extended key usage besides", 4)


def test_one_participant_id():
    """SB-0246, SB-0221: a certificate with two participant IDs fails the check.
    Mutation participant-ok: the ID check passes everything; TV-PKI-007 is then accepted."""
    unauthenticated(7, "two participant IDs", 4)


def test_hold_counts_as_revoked():
    """SB-1015, SB-0243: a certificate on hold, while the CRL lists it, is revoked.
    Mutation ignore-hold: serial 211 is struck from every CRL; TV-PKI-008 is then accepted."""
    unauthenticated(8, "put on hold", 4)


def test_signature_algorithm_of_table_7a():
    """SB-0242: ECDSA with SHA-512 is outside Table 7A.
    Mutation table-7a-adds-sha512: the algorithm joins the table; TV-PKI-009 is then accepted."""
    unauthenticated(9, "SHA-512", 4)


def test_key_on_p256_or_p384_before_the_signature():
    """SB-0256, SB-0641, SB-0620: a P-521 certificate is refused at gate 4, before the signature of gate 5.
    Mutation leaf-key-ok: any leaf key passes gate 4; TV-PKI-010 is then refused at gate 5."""
    unauthenticated(10, "P-521", 4)


def test_renewed_certificate_is_accepted():
    """SB-0249: the same ID with a new certificate and a new key pair is accepted.
    Mutation pin-the-key: only serial 203 of Client V passes; TV-PKI-011 is then refused."""
    accepted(11, "renewed certificate")


def test_ca_on_the_root_crl():
    """SB-0243: State A's CA on the root's CRL fails every certificate beneath it.
    Mutation ignore-root-crl: serial 2 is struck from every CRL; TV-PKI-013 is then accepted."""
    unauthenticated(13, "on the root’s CRL", 4)


def test_stale_crl_and_its_grace():
    """SB-0263, SB-0262: 8 h past the 24 h grace refuses a CA's certificates, 23 h after the next update does not.
    Mutation grace-unbounded: a CRL never goes stale; TV-PKI-014 and 015 then differ.
    Mutation grace-zero: a CRL goes stale at its next update; TV-PKI-016 is then refused."""
    refusal(14, "8 h past the 24 h grace", 401, "unauthenticated", False, gate=3)
    unauthenticated(15, "stale, while State B", 4)
    got = accepted(16, "inside the 24 h grace")
    assert {"issuer": "urn:sb:test:authority-a", "seq": 7} in got["relied_on"]["authority_statements"]
    assert [c["number"] for c in got["relied_on"]["crls"] if c["issuer"].startswith("CN=TEST-ONLY State A")] == [117]


def test_compromise_date_at_gate_7():
    """SB-1022, SB-1023, SB-0265, SB-0253: a credential first verified before the invalidity date counts; one first
    verified after it, or never, or signed with a key revoked without a date, is revoked; the record names the exact
    authorization.
    Mutation never-excuse: the exception is dropped; TV-PKI-017 is then refused.
    Mutation date-not-compared: a record of any time excuses; TV-PKI-018 is then accepted.
    Mutation record-not-needed: no record counts as verified; TV-PKI-019 is then accepted.
    Mutation no-date-is-far-future: an entry with no date is read as a far one; TV-PKI-020 is then accepted.
    Mutation match-by-jti: a record matches by jti; TV-PKI-021 is then accepted."""
    accepted(17, "07:00 before the 08:00")
    for n, fragment in ((18, "09:00, after the 08:00"), (19, "no record of first verification"),
                        (20, "no compromise date"), (21, "other bytes")):
        got = refusal(n, fragment, 403, "credential-invalid", True, gate=7)
        assert [(r["index"], r["reason"]) for r in got["rejected"]] == [(0, "revoked"), (1, "no-valid-parent")], got


def test_a_new_copy_after_the_compromise_date():
    """SB-0265, SB-1022, SB-1023, SB-0254: a new copy signed with a revoked key is discarded and the copy held stays.
    Mutation list-always-kept: the signer's revocation is not looked at; TV-PKI-022 and 023 are then used.
    Mutation list-no-date-ok: an entry with no date never drops a copy; TV-PKI-023 is then used."""
    for n, fragment in ((22, "compromise date"), (23, "no compromise date")):
        assert out(n, fragment) == {"outcome": "kept", "reason": "signer-revoked",
                                    "held": {"issuer": "urn:sb:test:authority-a", "list": "revocations", "seq": 31}}
