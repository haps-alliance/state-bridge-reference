"""Decision 0065, the vectors for its rulings: an answer below a list's level, the record of first verification, a revoked CA read
by its own reason, no statement and no lists, a flight with no position, a flight held to the credentials it is tagged with.

Each `check_*` function states, from the requirement it names (SB-5623, SB-0748, SB-0245, SB-0934, SB-0566, SB-1025, SB-0533,
SB-0265, SB-1022, SB-1023, SB-0522, SB-5607, SB-0558, SB-0578, SB-0721, SB-0670, SB-0694), what must hold of the vectors and of the
verifier: written from the requirement and from the test world, not from what the verifier prints. A test runs each check on the
real code; the table of mutations (rows T2-1 to T2-6) runs it on a mutant, and the check must fail
on it. A mutant is a monkeypatch of the named symbol, or a function compiled again from its source with one change, never an edit
of the tree.
"""
from __future__ import annotations

import json

import pytest

from conftest import REPO
from protocol_helpers import VREL, WORLD
from sbtools import certcheck, jws, pki as pkimod
from sbtools.ids import det_uuid
from sbtools.verifier import DISPATCH, checkin as checkin_mod, client as client_mod, compute, faults as faults_mod
from sbtools.verifier import held as held_mod, identification as identification_mod, lists as lists_mod, ois as ois_mod
from test_decision_0066 import _source_mutant, agrees, relied_crls  # noqa: F401

BUILT = pkimod.build(WORLD["pki"])
SA, SB = "urn:sb:test:authority-a", "urn:sb:test:authority-b"
T = WORLD["time"]
ROOT_SUBJECT = BUILT.identities["root-ca"].cert.subject.rfc4514_string()


def vec(suite: str, n: int) -> dict:
    return json.loads((REPO / VREL / "suites" / suite / f"TV-{suite.upper()}-{n:03d}.json").read_text(encoding="utf-8"))


def run(suite: str, n: int) -> dict:
    return compute(vec(suite, n), REPO)


# ------------------------------------------------------------------------------------------------------- mutants
def _wrap(keys, fn):
    def mutant(mp, tmp_path):
        for key in keys:
            real = DISPATCH[key]
            mp.setitem(DISPATCH, key, fn(real))
        return {}

    return mutant


ANSWERS = (("client", "area-answer"), ("client", "id-answer"))


def _discard_below_the_level(real):
    def wrapped(vector, held):
        out = real(vector, held)
        return {"outcome": "discarded", "fault_report": "signature-invalid"} if out.get("level_not_met") else out

    return wrapped


def _owe_no_level_report(real):
    def wrapped(vector, held):
        out = real(vector, held)
        if out.get("fault_report") == "level-not-met":
            out = {k: v for k, v in out.items() if k != "fault_report"}
        return out

    return wrapped


def _name_every_listing_authority(mp, tmp_path):
    def every(held, x5c, signer):
        found = [] if client_real(held, x5c, signer) == [] else [ls.authority for ls in held.listings_of(held.context["client"])]
        return list(dict.fromkeys(found))

    client_real = client_mod.level_not_met
    mp.setattr(client_mod, "level_not_met", every)
    mp.setattr(identification_mod, "level_not_met", every)
    return {}


def _level_applied_to_a_fault_report(mp, tmp_path):
    mutant = _source_mutant(faults_mod.compute_fault_report, "else held.check_cert(x5c, iss, None, None)",
                            'else held.check_cert(x5c, iss, None, "MediumDevice")')
    mp.setitem(DISPATCH, ("client", "fault-report"), mutant)
    mp.setitem(DISPATCH, ("ois", "fault-report"), mutant)
    return {}


def _no_level_applied_to_a_receipt(mp, tmp_path):
    old = '        result = held.listing_result(receipt.header["x5c"], iss, listings)\n'
    new = ('        result = held.check_cert(receipt.header["x5c"], iss, None, None)\n'
           '        result = result if result.ok else None\n')
    mp.setitem(DISPATCH, ("ois", "receipt"), _source_mutant(checkin_mod.compute_ois_receipt, old, new))
    return {}


def _level_applied_to_a_receipt_when_no_list_names_the_client(mp, tmp_path):
    old = '        result = held.check_cert(receipt.header["x5c"], iss, None, None)\n        result = result if result.ok else None'
    new = '        result = held.check_cert(receipt.header["x5c"], iss, None, "MediumDevice")\n        result = result if result.ok else None'
    mp.setitem(DISPATCH, ("ois", "receipt"), _source_mutant(checkin_mod.compute_ois_receipt, old, new))
    return {}


def _earlier_record_overwritten(mp, tmp_path):
    mp.setattr(held_mod.Held, "record_verified", lambda self, jti, compact: self.verified.__setitem__(jti, self.time))
    return {}


def _failed_authorization_recorded(mp, tmp_path):
    """An expired authorization (whose record is not kept) is recorded."""
    mutant = _source_mutant(ois_mod.examine, 'if a.jti and isinstance(claims.get("exp"), int) and held.time - LEEWAY <= claims["exp"]:', "if a.jti:")
    mp.setattr(ois_mod, "examine", mutant)
    return {}


def _only_what_passes_every_check_recorded(mp, tmp_path):
    """T3-6c b: an authorization rejected for any reason is left out of the record."""
    real = ois_mod.compute_ois

    def strict(vector, held):
        out = real(vector, held)
        if out.get("outcome") == "accepted":
            rejected = {w.get("jti") for w in out["warnings"] if w["code"] == "credential-rejected"}
            out = {**out, "first_verified": {k: v for k, v in out["first_verified"].items() if k not in rejected}}
        return out

    mp.setitem(DISPATCH, ("ois", "area-query"), strict)
    return {}


def _entity_lists_not_read_for_the_level(mp, tmp_path):
    """T3-6c c: only data-client lists are read for the minimum level, not an entity's client list."""
    mutant = _source_mutant(client_mod.level_not_met, "if ls.min_level is None or ls.authority in found:",
                            "if ls.min_level is None or ls.authority in found or ls.entity is not None:")
    mp.setattr(client_mod, "level_not_met", mutant)
    mp.setattr(identification_mod, "level_not_met", mutant)
    return {}


def _nothing_recorded(mp, tmp_path):
    mp.setattr(held_mod.Held, "record_verified", lambda self, jti, compact: None)
    return {}


def _exception_for_the_signer_only(mp, tmp_path):
    """The exception of SB-1022 is applied to the signer's own certificate only: an entry of the root's CRL (a CA's) refuses."""
    real_over_time, real_excused = lists_mod._signer_over_time, certcheck.excused_check

    def over_time(held, signer, fetched_at):
        if any(r.entry["issuer"] == ROOT_SUBJECT for r in signer.revoked):
            return "signer-revoked"
        return real_over_time(held, signer, fetched_at)

    def excused(result, first_verified, rerun):
        if any(e["issuer"] == ROOT_SUBJECT for e in result.revoked):
            return result
        return real_excused(result, first_verified, rerun)

    mp.setattr(lists_mod, "_signer_over_time", over_time)
    mp.setattr(certcheck, "excused_check", excused)
    return {}


def _reason_ignored(mp, tmp_path):
    mp.setattr(certcheck, "kept_before", lambda entry: entry["invalidity_date"] if entry["invalidity_date"] is not None else entry["revoked_at"])
    return {}


def _fetch_time_ignored(mp, tmp_path):
    real = lists_mod._signer_over_time
    mp.setattr(lists_mod, "_signer_over_time", lambda held, signer, fetched_at: real(held, signer, None if fetched_at is None else 0))
    return {}


def _list_counts_without_its_statement(mp, tmp_path):
    mutant = _source_mutant(lists_mod.load_held, 'and c.get("iss") in held.statements:', ":")
    mp.setattr(lists_mod, "load_held", mutant)
    return {}


def _vertical_limits_skipped_without_a_position(mp, tmp_path):
    mutant = _source_mutant(identification_mod._flight_area_route,
                            "and (lk.vertical is None or payloads.area_within(area, *lk.vertical))", "and True")
    mp.setattr(identification_mod, "_flight_area_route", mutant)
    return {}


def _every_flight_with_no_position_refused(mp, tmp_path):
    mutant = _source_mutant(identification_mod.compute_ois_id, 'if entry is None or entry["operator_id"] not in receipt:',
                            'if entry is None or "position" not in entry or entry["operator_id"] not in receipt:')
    mp.setitem(DISPATCH, ("ois", "id-query"), mutant)
    return {}


def _a_flight_through_any_stated_chain(mp, tmp_path):
    mutant = _source_mutant(client_mod.compute_client, 'tagged = [ch for ch in chains if ch.credential.claims["jti"] in f["credentials"]]',
                            "tagged = chains")
    mp.setitem(DISPATCH, ("client", "area-answer"), mutant)
    return {}


# ----------------------------------------------------------------------------------------------------- the checks
def check_an_answer_below_the_level_is_kept_and_reported(**_):
    """SB-5623, SB-0748, SB-0245, SB-0690, SB-0933 (T2-1 a to e; TV-AQ-181 to 184, TV-ID-066): the certificate `ois-x-low` is
    LowDevice, the ordinary one MediumDevice; State A's list names Client V at MediumDevice. An answer signed with the low one is
    kept (accepted, no anomaly) and reported `level-not-met`, naming State A's authority; with a second list that sets no minimum,
    State A's authority alone; signed with the ordinary one, no report; and when the answer owes a content report first, that one
    is sent, the level report waiting for a later answer."""
    levels = WORLD["pki"]["levels"]
    for name, level in (("ois-x-low", "LowDevice"), ("ois-x", "MediumDevice")):
        oids = {p.policy_identifier.dotted_string for p in BUILT.identities[name].cert.extensions.get_extension_for_class(
            pkimod.x509.CertificatePolicies).value}
        assert levels[level] in oids and levels["MediumDeviceHardware"] not in oids, name
    assert ("MediumDevice" in {m for m in levels} and "LowDevice" in levels)
    for suite, n in (("aq", 181), ("aq", 182), ("id", 66)):
        assert run(suite, n) == {"outcome": "accepted", "anomalies": [], "fault_report": "level-not-met", "level_not_met": [SA]}, (suite, n)
    assert run("aq", 183) == {"outcome": "accepted", "anomalies": []}
    out = run("aq", 184)
    assert out["fault_report"] == "content-invalid" and [a["reason"] for a in out["anomalies"]] == ["area"]
    for suite, n in (("aq", 181), ("aq", 182), ("aq", 183), ("aq", 184), ("id", 66)):
        assert agrees(suite, n) == [], (suite, n)
    assert "level_not_met" not in vec("aq", 184)["expected"]
    # T3-6c c: a client named only by an entity's client list is held to the minimum level of the data-client list that names it
    assert run("aq", 189) == {"outcome": "accepted", "anomalies": [], "fault_report": "level-not-met", "level_not_met": [SA]}
    assert agrees("aq", 189) == []


def check_a_fault_report_and_a_receipt_are_held_to_the_level_only_while_a_list_names_the_sender(**_):
    """SB-0934, SB-0245, SB-0566 (T2-1 f to h; TV-ERR-032, TV-CI-136, TV-CI-137): a fault report an OIS sends is held to the anchors
    alone, at no level (a LowDevice certificate, a MediumDevice list): accepted, 202. A receipt a client sends is held to a list's
    level while a list names the client: discarded signature-invalid, reported to the client's address; once no list names it, to the
    anchors alone, so the receipt of a check-out signed with the LowDevice certificate is accepted."""
    out = run("err", 32)
    receipt = out.get("receipt", {})
    assert (out["outcome"], out.get("status"), receipt.get("iss"), receipt.get("aud")) == ("accepted", 202, "urn:sb:test:client-v", "urn:sb:test:ois-x")
    assert run("ci", 136) == {"outcome": "discarded", "fault_report": {
        "code": "signature-invalid", "to": "https://client-v.example.test/statebridge/v0/fault-reports"}}
    assert run("ci", 137) == {"outcome": "accepted"}
    assert vec("ci", 137)["context"]["lists"] == []


def check_the_first_verification_of_an_authorization_is_recorded(**_):
    """SB-1025 (T2-2; TV-PKI-040 to 042): an accepted query gives, for each authorization it verified with success, the time of its
    first verification: the OIS's clock when it held no record, the record's time when it held one (never overwritten); an
    authorization that fails its checks is not recorded."""
    c1, d1, old = (det_uuid(n) for n in ("C1", "D1", "C1-old"))
    assert run("pki", 40)["first_verified"] == {c1: T, d1: T}
    assert run("pki", 41)["first_verified"] == {c1: T - 7200, d1: T}
    out = run("pki", 42)
    assert out["first_verified"] == {c1: T, d1: T} and old not in out["first_verified"]
    assert [(w["jti"], w["reason"]) for w in out["warnings"]] == [(old, "expired")]
    out = run("pki", 46)  # T3-6c b: the signature verifies, the limit cannot be applied: recorded all the same
    assert out["first_verified"] == {c1: T, d1: T, det_uuid("C1-mix"): T}
    assert [(w["jti"], w["reason"]) for w in out["warnings"]] == [(det_uuid("C1-mix"), "limit-not-evaluable")]
    for n in (40, 41, 42, 46):
        assert agrees("pki", n) == [], n


def check_a_revoked_ca_is_read_by_its_own_reason(**_):
    """SB-0533, SB-0265, SB-1022, SB-1023 (T2-3; TV-LIST-057 to 060, TV-PKI-043 to 045): a CA on the path revoked as superseded keeps
    the list copy fetched before the revocation time (11:00Z) and drops one fetched after it; revoked for CA compromise it keeps
    nothing; a new copy signed under it is refused. A delegation under a revoked CA, in the record of first verification before
    the revocation time, counts when the reason is superseded; with no record, or for CA compromise, it is rejected `revoked`, the
    credential beside it `wrong-subject`, and the request is refused credential-invalid."""
    held12 = {"issuer": SA, "list": "authority-statement", "seq": 7}  # the authority's statement is the list under test (T3-6c a)
    assert run("list", 57) == {"outcome": "kept", "reason": "fetch-failed", "held": held12}
    assert run("list", 58) == {"outcome": "absent", "reason": "signer-revoked", "held": None}
    assert run("list", 59) == {"outcome": "absent", "reason": "signer-revoked", "held": None}
    assert run("list", 60) == {"outcome": "kept", "reason": "signer-revoked", "held": held12}
    ok = run("pki", 43)
    assert ok["outcome"] == "accepted" and [c["authorizations"] for c in ok["chains"]] == [[det_uuid("C1"), det_uuid("D1")]]
    for n in (44, 45):
        out = run("pki", n)
        assert (out["outcome"], out["status"], out["code"], out["gate"]) == ("refused", 403, "credential-invalid", 7), n
        assert out["rejected"] == [{"index": 0, "jti": det_uuid("C1"), "reason": "wrong-subject"},
                                   {"index": 1, "jti": det_uuid("D1"), "reason": "revoked"}], n
    for suite, n in (("list", 57), ("list", 58), ("list", 59), ("list", 60), ("pki", 43), ("pki", 44), ("pki", 45)):
        assert agrees(suite, n) == [], (suite, n)


def check_no_statement_no_lists(**_):
    """SB-0522, SB-0640, SB-0558, SB-0578, SB-5607 (T2-4; TV-CI-138, TV-CI-139, TV-AQ-185): State A's statement, signed under State B's
    CA, does not count, so State A's data-client list counts for nothing: a check-in is 401 unauthenticated at step 3 and a check-out
    is accepted; an area query that carries a credential of each state is answered through State B alone, State A's credential
    `issuer-not-trusted`, and `relied_on` names no list of State A's authority."""
    out = run("ci", 138)
    assert (out["outcome"], out.get("status"), out.get("code"), out.get("signed"), out.get("step")) == ("refused", 401, "unauthenticated", False, 3)
    out = run("ci", 139)
    assert out["outcome"] == "accepted" and out.get("check_out") is True and out.get("allowed_by") == []
    out = run("aq", 185)
    assert out["outcome"] == "accepted"
    assert [(w["reason"]) for w in out["warnings"] if w["code"] == "credential-rejected"] == ["issuer-not-trusted", "no-valid-parent"]
    assert [c["authorizations"] for c in out["chains"]] == [[det_uuid("CB2"), det_uuid("D5")]]
    relied = out["relied_on"]
    assert all(x["issuer"] == SB for x in relied["authority_statements"] + relied["client_lists"])
    assert SA not in {x["issuer"] for k in ("authority_statements", "client_lists", "revocation_lists") for x in relied[k]}
    for suite, n in (("ci", 138), ("ci", 139), ("aq", 185)):
        assert agrees(suite, n) == [], (suite, n)


def check_a_flight_with_no_position_is_tested_on_its_areas_range(**_):
    """SB-0721, SB-0670 (T2-5; TV-ID-067 to 069, TV-AQ-186): N1 has no position and is named by the current area CN1, 15,000 to
    22,000 m barometric. Identified by the cooperative-zone route under a chain with no vertical limit, and under one whose limits
    (17,000 to 20,000 m) the range meets; not available under limits wholly above the ceiling (23,000 to 30,000 m). An area query
    does not return it, and returns its area."""
    n1 = det_uuid("flight:N1")
    for n in (67, 68):
        (result,) = run("id", n)["results"]
        assert {k: v for k, v in result.items() if k != "identification"} == {
            "id": n1, "status": "identified", "credentials": [det_uuid("C1")], "by": "cooperative-zone", "aircraft": True}, n
    assert run("id", 69)["results"] == [{"id": n1, "status": "not-available"}]
    out = run("aq", 186)
    assert out["flights"] == [] and [a["zone"] for a in out["cooperative_zones"]] == [det_uuid("area:CN1")]
    flights = json.loads((REPO / VREL / "fixtures" / "derived" / "id" / "nopos.fleet.json").read_text(encoding="utf-8"))["flights"]
    assert len(flights) == 1 and "position" not in flights[0] and flights[0]["flight_id"] == n1
    for suite, n in (("id", 67), ("id", 68), ("id", 69), ("aq", 186)):
        assert agrees(suite, n) == [], (suite, n)


def check_a_flight_is_held_to_the_credentials_it_is_tagged_with(**_):
    """SB-0694 (T2-6; TV-AQ-187, TV-AQ-188): the request carries State A's chain (C1, D1) and State B's (CB2, D5) and the answer states
    both; F10 lies in XBBA, which State B's chain allows and State A's does not. Tagged with C1 only, it is an anomaly, reason area,
    reported content-invalid; tagged with CB2, it is kept."""
    f10 = det_uuid("flight:F10")
    out = run("aq", 187)
    assert (out["outcome"], out["anomalies"], out.get("fault_report")) == ("accepted", [{"flight": f10, "reason": "area"}], "content-invalid")
    out = run("aq", 188)
    assert (out["outcome"], out["anomalies"], out.get("fault_report")) == ("accepted", [], None)
    claims = jws.parse(vec("aq", 187)["input"]["response"]["body"]).claims
    assert [c["authorizations"][0] for c in claims["area_applied"]["chains"]] == [det_uuid("C1"), det_uuid("CB2")]
    assert claims["flights"][0]["credentials"] == [det_uuid("C1")]
    assert jws.parse(vec("aq", 188)["input"]["response"]["body"]).claims["flights"][0]["credentials"] == [det_uuid("CB2")]


CHECKS = [check_an_answer_below_the_level_is_kept_and_reported,
          check_a_fault_report_and_a_receipt_are_held_to_the_level_only_while_a_list_names_the_sender,
          check_the_first_verification_of_an_authorization_is_recorded, check_a_revoked_ca_is_read_by_its_own_reason,
          check_no_statement_no_lists, check_a_flight_with_no_position_is_tested_on_its_areas_range,
          check_a_flight_is_held_to_the_credentials_it_is_tagged_with]


@pytest.mark.parametrize("check", CHECKS, ids=lambda c: c.__name__)
def test_the_check_holds_on_the_real_verifier(check):
    check()


# ----------------------------------------------------------------------------------------------------- mutations
LEVEL, ACCESS = CHECKS[0], CHECKS[1]
MUTATIONS = {
    "T2-1: an answer below the level discarded": (LEVEL, _wrap(ANSWERS, _discard_below_the_level)),
    "T2-1: no level report owed": (LEVEL, _wrap(ANSWERS, _owe_no_level_report)),
    "T2-1: every listing authority named": (LEVEL, _name_every_listing_authority),
    "T2-1: the level applied to a fault report": (ACCESS, _level_applied_to_a_fault_report),
    "T2-1: no level applied to a receipt": (ACCESS, _no_level_applied_to_a_receipt),
    "T2-1: the level applied to a receipt when no list names the client": (ACCESS, _level_applied_to_a_receipt_when_no_list_names_the_client),
    "T2-2: an earlier record overwritten": (CHECKS[2], _earlier_record_overwritten),
    "T2-2: a failed authorization recorded": (CHECKS[2], _failed_authorization_recorded),
    "T3-6c b: only what passes every check recorded": (CHECKS[2], _only_what_passes_every_check_recorded),
    "T3-6c c: only data-client lists read for the level": (LEVEL, _entity_lists_not_read_for_the_level),
    "T2-2: nothing recorded": (CHECKS[2], _nothing_recorded),
    "T2-3: the exception for the signer's own certificate only": (CHECKS[3], _exception_for_the_signer_only),
    "T2-3: the reason ignored": (CHECKS[3], _reason_ignored),
    "T2-3: the fetch time ignored": (CHECKS[3], _fetch_time_ignored),
    "T2-4: a list counts without its statement": (CHECKS[4], _list_counts_without_its_statement),
    "T2-5: the vertical limits skipped for a flight with no position": (CHECKS[5], _vertical_limits_skipped_without_a_position),
    "T2-5: every flight with no position refused": (CHECKS[5], _every_flight_with_no_position_refused),
    "T2-6: a flight passed through any stated chain": (CHECKS[6], _a_flight_through_any_stated_chain),
}


@pytest.mark.parametrize("name", list(MUTATIONS))
def test_mutation_turns_the_check_red(name, monkeypatch, tmp_path):
    check, apply = MUTATIONS[name]
    kwargs = apply(monkeypatch, tmp_path / "mutant")
    with pytest.raises(AssertionError):
        check(**kwargs)
