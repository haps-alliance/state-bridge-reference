"""Decisions 0058 and 0059: a revocation's reason decides what a receiver keeps; a CRL that cannot be fetched.

Each `check_*` function states, from the decisions and the requirements they amend (SB-1022, SB-1023, SB-0265, SB-0533,
SB-0263, SB-0253), what the verifier must compute for some vectors, written from the rule and from the test world, not from
what the verifier prints. In the world the time is 14:00Z on 2 November 2026, and State A's CRL 119 lists, each revoked at
11:00Z: serial 209 (key compromise, invalidity date 08:00Z), 210 (key compromise, no date), 221 (superseded, no date), 222
(cessation of operation, no date), 223 (no reason, no date) and 224 (superseded, invalidity date 08:00Z), all certificates
of Authority A. State B's CRL 5 had its next update at 06:00Z on 1 November, 32 h before, so 8 h past the 24 h grace. A copy
held is fetched, and an authorization first verified, at 07:00Z (before 11:00Z), 09:00Z, 11:00Z or 12:00Z (after it).

A test runs each check on the real code; the table of mutations runs it on a mutant, and the check must fail. The mutants
are named in the first column of MUTATIONS, by their row. Rows 8 (the same copy counts again
once a good CRL is held) and 10 (an older CRL is not taken) have no vector: the verifier judges a vector at one time with
the CRLs its context gives, one per CA, and models neither a sequence of CRLs nor a CRL offered against one held.
"""
from __future__ import annotations

import json

import pytest

from conftest import REPO
from protocol_helpers import VREL
from sbtools import certcheck
from sbtools.ids import det_uuid
from sbtools.verifier import compute, held as held_mod, ois

VEC = REPO / VREL / "suites"
F = lambda n: det_uuid("flight:" + n)  # noqa: E731
J = lambda n: det_uuid(n)  # noqa: E731
HELD_31 = {"issuer": "urn:sb:test:authority-a", "list": "revocations", "seq": 31}


def run(suite: str, n: int) -> dict:
    v = json.loads((VEC / suite / f"TV-{suite.upper()}-{n:03d}.json").read_text(encoding="utf-8"))
    return compute(v, REPO)


def _kept(out: dict) -> bool:
    """A held copy that still counts, the fetch having failed (SB-0529)."""
    return (out["outcome"], out.get("reason"), out["held"]) == ("kept", "fetch-failed", HELD_31)


def _absent(out: dict) -> bool:
    """A held copy that counts as absent because its signer is revoked (SB-0533)."""
    return (out["outcome"], out.get("reason"), out["held"]) == ("absent", "signer-revoked", None)


def _kept_with_any_reason(out: dict) -> bool:
    """A held copy that still counts, whatever the new copy's fate."""
    return (out["outcome"], out["held"]) == ("kept", HELD_31)


def _refused_revoked(out: dict, credential: str) -> bool:
    """The credential revoked and the delegation D1, its only child, with no valid parent: a signed 403 at gate 7."""
    return ((out["outcome"], out.get("code"), out.get("gate")) == ("refused", "credential-invalid", 7)
            and out["rejected"] == [{"index": 0, "jti": J(credential), "reason": "revoked"},
                                    {"index": 1, "jti": J("D1"), "reason": "no-valid-parent"}])


def _accepted_chain(out: dict, credential: str) -> bool:
    """The chain of TV-AQ-001 with this credential: XAAA and XAAB, F1 returned, no warning."""
    return (out["outcome"] == "accepted" and out["warnings"] == []
            and out["chains"] == [{"authorizations": [J(credential), J("D1")], "regions": ["XAAA", "XAAB"], "capped": [],
                                   "boundary_map": "bm-1"}]
            and out["flights"] == [F("F1")])


# ------------------------------------------------------------------------------------------------------- mutants
def _no_date_as_today(mp):
    """Row 1 and 2: every entry with no invalidity date keeps nothing, whatever its reason, as before decision 0058."""
    mp.setattr(certcheck, "kept_before", lambda e: e["invalidity_date"])
    return {}


def _excuse_whatever_the_time(mp):
    """Row 3: a superseded or retired entry keeps what was held, whenever it was first fetched or verified."""
    mp.setattr(certcheck, "kept_before", lambda e: e["invalidity_date"] if e["invalidity_date"] is not None
               else (2 ** 62 if e["reason"] in certcheck.KEEPING_REASONS else None))
    return {}


def _excuse_no_reason(mp):
    """Row 4: an entry with no reason keeps what was held before its revocation time."""
    mp.setattr(certcheck, "KEEPING_REASONS", (*certcheck.KEEPING_REASONS, None))
    return {}


def _excuse_any_reason(mp):
    """Row 5: every entry with no invalidity date keeps what was held before its revocation time, key compromise included."""
    mp.setattr(certcheck, "kept_before", lambda e: e["invalidity_date"] if e["invalidity_date"] is not None else e["revoked_at"])
    return {}


def _excuse_superseded_only(mp):
    """Row 6: cessation of operation keeps nothing."""
    mp.setattr(certcheck, "KEEPING_REASONS", ("superseded",))
    return {}


def _revocation_time_beats_the_date(mp):
    """Beside the table: a superseded entry is read by its revocation time even when it carries an invalidity date."""
    def kept_before(e):
        if e["reason"] in certcheck.KEEPING_REASONS:
            return e["revoked_at"]
        return e["invalidity_date"]

    mp.setattr(certcheck, "kept_before", kept_before)
    return {}


def _grace_for_new_messages_only(mp):
    """Row 7: the lists and statements a receiver holds, all loaded with the vector's context, are judged without the CRL
    grace; the request and its authorizations, checked afterwards, with it."""
    original = held_mod.load

    def load(vector, root):
        real = certcheck.CRL_GRACE_S
        certcheck.CRL_GRACE_S = 10 ** 12
        try:
            return original(vector, root)
        finally:
            certcheck.CRL_GRACE_S = real

    mp.setattr(held_mod, "load", load)
    return {}


def _stale_as_signature_invalid(mp):
    """Row 9: an authorization whose signer's CA is past its CRL grace, or has none held, gets signature-invalid."""
    original = ois.cert_sub_reason
    mp.setattr(ois, "cert_sub_reason", lambda reason: "signature-invalid" if reason in ("crl-stale", "crl-missing") else original(reason))
    return {}


# ----------------------------------------------------------------------------------------------------- the checks
def check_superseded_copy_fetched_before_is_kept(**_):
    """Row 1, SB-1022, SB-0533 (TV-LIST-049): a copy signed by serial 221 (superseded, no date), fetched at 07:00Z, before
    the revocation time, is kept as an invalidity date at 11:00Z would keep it; the fetch failing, it still counts."""
    assert _kept(run("list", 49))


def check_superseded_authorization_verified_before_counts(**_):
    """Row 2, SB-1022, SB-0265 (TV-PKI-032): the credential signed by serial 221, first verified at 07:00Z, still counts,
    and its chain with D1 is the chain of TV-AQ-001."""
    assert _accepted_chain(run("pki", 32), "C1-sup")


def check_first_seen_after_the_revocation_time_is_refused(**_):
    """Row 3 (TV-LIST-050, TV-LIST-051, TV-PKI-033): under serial 221, a copy fetched at 12:00Z, or at 11:00Z itself, which
    is not before the revocation time, counts as absent; the credential first verified at 12:00Z is revoked."""
    assert _absent(run("list", 50))
    assert _absent(run("list", 51))
    assert _refused_revoked(run("pki", 33), "C1-sup")


def check_no_reason_keeps_nothing(**_):
    """Row 4, SB-1023 (TV-LIST-052, TV-PKI-034): serial 223 has neither a reason nor a date, so the copy fetched at 07:00Z
    counts as absent and the credential first verified at 07:00Z is revoked."""
    assert _absent(run("list", 52))
    assert _refused_revoked(run("pki", 34), "C1-unr")


def check_key_compromise_without_a_date_keeps_nothing(**_):
    """Row 5, SB-1023 (TV-LIST-019, TV-PKI-020): serial 210 is revoked for key compromise with no date, so the copy fetched
    at 07:00Z counts as absent and the credential first verified at 07:00Z is revoked."""
    assert _absent(run("list", 19))
    assert _refused_revoked(run("pki", 20), "C1-rev")


def check_cessation_of_operation_keeps_as_superseded(**_):
    """Row 6, SB-1022 (TV-LIST-053, TV-PKI-035): serial 222, cessation of operation with no date: the copy fetched at 07:00Z
    is kept and the credential first verified at 07:00Z counts."""
    assert _kept(run("list", 53))
    assert _accepted_chain(run("pki", 35), "C1-ret")


def check_an_invalidity_date_decides_whatever_the_reason(**_):
    """Decision 0058, SB-1022 (TV-LIST-054, TV-LIST-017, TV-LIST-018): serial 224 is superseded with the date 08:00Z, so a
    copy fetched at 09:00Z counts as absent, though fetched before the revocation time; serial 209 is read by its date as
    before (kept at 07:00Z, absent at 09:00Z)."""
    assert _absent(run("list", 54))
    assert _kept_with_any_reason(run("list", 17))
    assert _absent(run("list", 18))


def check_held_copies_under_a_stale_ca_count_as_absent(**_):
    """Row 7, SB-0263 (TV-PKI-014, TV-PKI-016): with State A's CRL 116, 8 h past its grace, State A's statement and lists,
    held and signed under State A's CA, count as absent, so no list names Client V and gate 3 refuses, unsigned; with CRL
    117, an hour inside the grace, the same request is accepted."""
    out = run("pki", 14)
    assert (out["outcome"], out["status"], out["code"], out["signed"], out["gate"]) == ("refused", 401, "unauthenticated", False, 3)
    assert run("pki", 16)["outcome"] == "accepted"


def check_an_authorization_under_a_stale_ca_is_crl_stale(**_):
    """Row 9, SB-0253, SB-0263, SB-0262 (TV-PKI-036, TV-PKI-037): the delegation signed under State B's CA, whose CRL is
    past its grace (CRL 5) or not held, gets crl-stale, and C1, to Entity E, is wrong-subject; the request's own
    certificate under a stale CA stays the unsigned 401 at gate 4 (TV-PKI-015, TV-PKI-031)."""
    rejected = [{"index": 0, "jti": J("C1"), "reason": "wrong-subject"}, {"index": 1, "jti": J("D1-under-b"), "reason": "crl-stale"}]
    for n in (36, 37):
        out = run("pki", n)
        assert (out["outcome"], out["code"], out["signed"], out["gate"]) == ("refused", "credential-invalid", True, 7), n
        assert out["rejected"] == rejected, n
    for n in (15, 31):
        out = run("pki", n)
        assert (out["code"], out["signed"], out["gate"]) == ("unauthenticated", False, 4), n


CHECKS = [check_superseded_copy_fetched_before_is_kept, check_superseded_authorization_verified_before_counts,
          check_first_seen_after_the_revocation_time_is_refused, check_no_reason_keeps_nothing,
          check_key_compromise_without_a_date_keeps_nothing, check_cessation_of_operation_keeps_as_superseded,
          check_an_invalidity_date_decides_whatever_the_reason, check_held_copies_under_a_stale_ca_count_as_absent,
          check_an_authorization_under_a_stale_ca_is_crl_stale]


@pytest.mark.parametrize("check", CHECKS, ids=lambda c: c.__name__)
def test_the_check_holds_on_the_real_verifier(check):
    check()


def test_the_keeping_reasons_are_exactly_two():
    """Decision 0058: superseded and cessation of operation keep; key compromise, CA compromise, every other reason of RFC
    5280, section 5.3.1, and no reason keep nothing; an invalidity date decides whatever the reason."""
    from cryptography import x509
    entry = lambda reason, date=None: {"reason": reason, "invalidity_date": date, "revoked_at": 1000}  # noqa: E731
    keeping = {r.name for r in x509.ReasonFlags if certcheck.kept_before(entry(r.name)) is not None}
    assert keeping == {"superseded", "cessation_of_operation"}
    assert certcheck.kept_before(entry(None)) is None
    assert certcheck.kept_before(entry("superseded")) == 1000
    for r in x509.ReasonFlags:
        assert certcheck.kept_before(entry(r.name, 500)) == 500, r.name


# ----------------------------------------------------------------------------------------------------- mutations
MUTATIONS = {
    "1: treat every entry with no invalidity date as today": (check_superseded_copy_fetched_before_is_kept, _no_date_as_today),
    "2: treat every entry with no invalidity date as today": (check_superseded_authorization_verified_before_counts, _no_date_as_today),
    "3: excuse whatever the time": (check_first_seen_after_the_revocation_time_is_refused, _excuse_whatever_the_time),
    "4: excuse an entry with no reason": (check_no_reason_keeps_nothing, _excuse_no_reason),
    "5: excuse on any reason": (check_key_compromise_without_a_date_keeps_nothing, _excuse_any_reason),
    "6: excuse superseded only": (check_cessation_of_operation_keeps_as_superseded, _excuse_superseded_only),
    "a superseded entry read by its revocation time despite a date": (check_an_invalidity_date_decides_whatever_the_reason,
                                                                       _revocation_time_beats_the_date),
    "7: check the grace for new messages only": (check_held_copies_under_a_stale_ca_count_as_absent, _grace_for_new_messages_only),
    "9: map it to signature-invalid": (check_an_authorization_under_a_stale_ca_is_crl_stale, _stale_as_signature_invalid),
}


@pytest.mark.parametrize("name", list(MUTATIONS))
def test_mutation_turns_the_check_red(name, monkeypatch):
    check, apply = MUTATIONS[name]
    kwargs = apply(monkeypatch)
    with pytest.raises(AssertionError):
        check(**kwargs)
