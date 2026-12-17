"""The check-in suite's verifier (sbtools/verifier/checkin.py), against statements of the requirements written here.

Each test reads vectors of TV-CI by ID, with a fragment of the title as a guard against renumbering, runs the verifier
and compares with what the requirements say. The expected values below are written from sections 4 and 5, not from
the vectors' own expected outcomes.
"""
from __future__ import annotations

import json

import pytest

from conftest import REPO
from protocol_helpers import VREL
from sbtools.verifier import compute

SUITE = REPO / VREL / "suites" / "ci"
A, B, E = "urn:sb:test:authority-a", "urn:sb:test:authority-b", "urn:sb:test:entity-e"
T = 1793628000


def vec(n: int, fragment: str) -> dict:
    v = json.loads((SUITE / f"TV-CI-{n:03d}.json").read_text(encoding="utf-8"))
    assert fragment in v["title"], f"TV-CI-{n:03d} is {v['title']!r}"
    return v


def out(n: int, fragment: str) -> dict:
    return compute(vec(n, fragment), REPO)


def refusal(n: int, fragment: str, status: int, code: str, signed: bool, step: int) -> dict:
    got = out(n, fragment)
    assert got["outcome"] == "refused", got
    assert (got["status"], got["code"], got["signed"], got["step"]) == (status, code, signed, step), got
    return got


def accepted(n: int, fragment: str) -> dict:
    got = out(n, fragment)
    assert got["outcome"] == "accepted" and got["status"] == 200, got
    return got


def test_steps_in_order():
    # SB-0550: the first failing check of the figure refuses.
    refusal(26, "fails step 2 and step 4", 401, "unauthenticated", False, 2)
    refusal(27, "fails step 4 and step 6", 401, "unauthenticated", False, 4)
    refusal(29, "fails step 6 and step 7", 403, "ois-blocked", True, 6)


def test_unsigned_until_the_signature_validates():
    # SB-0562: unsigned through step 5 (a 429 never signed), signed at steps 6 and 7.
    steps = {}
    for n in range(1, 80):
        v = json.loads((SUITE / f"TV-CI-{n:03d}.json").read_text(encoding="utf-8"))
        got = compute(v, REPO)
        if got["outcome"] == "refused":
            assert got["signed"] == (got["step"] >= 6), (v["id"], got)
            steps.setdefault(got["step"], []).append(v["id"])
    assert set(steps) == {1, 2, 3, 4, 5, 6, 7}
    refusal(24, "step 5, unsigned", 429, "rate-limited", False, 5)
    assert out(24, "step 5")["retry_after"] is True


def test_check_out_skips_policy_and_version():
    # SB-0578: a blocked OIS’s check-out, one in an unknown version and one a few seconds after the last are accepted.
    got = accepted(67, "A check-out is accepted though its OIS is blocked")
    assert got["check_out"] is True
    accepted(69, "check-out in a core version the client does not know")
    accepted(70, "check-out 10 s after")
    # The same OIS’s check-in under that list is refused (SB-0404): the list does block.
    refusal(36, "A list that blocks the OIS refuses it", 403, "ois-blocked", True, 6)
    # Identity is still checked.
    refusal(68, "check-out addressed to another participant", 401, "unauthenticated", False, 2)
    refusal(71, "check-out whose signature does not verify", 401, "unauthenticated", False, 4)


def test_lease_exactly_24_h():
    # SB-0556: iat + 86,399 and iat + 86,401 are malformed at step 2, unsigned; iat + 86,400 is accepted.
    refusal(15, "1 s short of 24 h", 400, "malformed", False, 2)
    refusal(16, "1 s over 24 h", 400, "malformed", False, 2)
    assert accepted(1, "passes every check")["receipt"]["lease_until"] == T + 86400


def test_endpoint_rule():
    # SB-0546, SB-0557: zero, five and an http endpoint are refused; two https endpoints are accepted.
    refusal(17, "without any endpoint", 400, "malformed", False, 2)
    refusal(18, "five endpoints", 400, "malformed", False, 2)
    refusal(19, "http endpoint", 400, "malformed", False, 2)
    accepted(1, "passes every check")


def test_policy_table():
    # Section 4’s table, one cell each.
    refusal(30, "requires a compliance certificate refuses a check-in that carries none", 403, "ois-not-authorized", True, 6)
    assert accepted(31, "requires a compliance certificate allows a check-in that carries a valid one")["unauthorized"] == []
    got = accepted(32, "flags compliance allows a check-in without a certificate")
    assert got["unauthorized"] == [A] and got["allowed_by"] == [{"issuer": A, "seq": 22}]
    assert accepted(33, "flags compliance marks nothing")["unauthorized"] == []
    assert accepted(34, "sets compliance to none")["unauthorized"] == []
    accepted(35, "no OIS policy checks no certificate")
    refusal(36, "blocks the OIS refuses it though", 403, "ois-blocked", True, 6)
    refusal(37, "flags compliance still refuses a blocked OIS", 403, "ois-blocked", True, 6)
    refusal(38, "requires a certificate and blocks the OIS", 403, "ois-blocked", True, 6)


def test_any_list_allows():
    # SB-0405: one allowing list is enough, and it alone is named.
    assert accepted(39, "one that allows and one that blocks")["allowed_by"] == [{"issuer": A, "seq": 12}]
    assert accepted(42, "one that requires a certificate the check-in lacks and one that sets no policy")["allowed_by"] == [{"issuer": B, "seq": 5}]


def test_blocked_versus_not_authorized():
    # SB-0432: ois-blocked only when every list blocks.
    refusal(40, "both block the OIS", 403, "ois-blocked", True, 6)
    refusal(41, "one that blocks and one that requires", 403, "ois-not-authorized", True, 6)


def test_min_level_per_list():
    # SB-0407: a level-failing list is left out of allowed_by while another allows; with a required list and no certificate it
    # is ois-not-authorized at step 6; with only the level-failing list the check-in stops at step 3 (SB-0558).
    assert accepted(44, "minimum level OIS X does not reach allows nothing")["allowed_by"] == [{"issuer": B, "seq": 5}]
    refusal(46, "level-failing list and a list that requires", 403, "ois-not-authorized", True, 6)
    refusal(22, "only list naming the client sets a level", 401, "unauthenticated", False, 3)
    got = accepted(45, "flags compliance but whose minimum level")
    assert got["unauthorized"] == [] and got["allowed_by"] == [{"issuer": B, "seq": 5}]


BAD_CERTS = [
    (47, "tester that only State B’s statement names"), (48, "tester signs through a CA"), (49, "typ sb-authorization+jwt"),
    (50, "claim the schema does not have"), (51, "signature does not verify"), (52, "for another OIS"),
    (53, "whose ca does not name"), (54, "31 s past its expiry"), (55, "valid from 31 s in the future"),
    (56, "whose versions do not hold"), (57, "revocation list names"), (58, "holds no revocation list"),
    (59, "past its expiry"),
]


def test_compliance_checks():
    # SB-0420 to SB-0425, SB-0411: each broken check makes the certificate invalid, so a required list refuses.
    for n, fragment in BAD_CERTS:
        refusal(n, fragment, 403, "ois-not-authorized", True, 6)
    # A list in State B, whose statement names no tester, does not honour a certificate valid in State A.
    refusal(43, "tester its own state", 403, "ois-not-authorized", True, 6)
    # Under warn, an invalid certificate is no certificate: allowed and marked.
    assert accepted(62, "marks the authority when the certificate is not valid")["unauthorized"] == [A]


def test_compliance_leeway():
    # SB-0423: exp 30 s past and nbf 30 s ahead are valid; 31 s are not.
    accepted(60, "30 s past its expiry")
    accepted(61, "from 30 s in the future")
    refusal(54, "31 s past its expiry", 403, "ois-not-authorized", True, 6)
    refusal(55, "from 31 s in the future", 403, "ois-not-authorized", True, 6)


def test_receipt_contents():
    got = accepted(1, "passes every check")
    # `operator_entries` (the operators whole) is compared only where a vector states it: it is left out here.
    assert {k: v for k, v in got["receipt"].items() if k != "operator_entries"} == {
        "lease_until": T + 86400, "operators": ["urn:sb:test:operator-a", "urn:sb:test:operator-b"], "versions": [{"core": "0.0", "status": "preferred"}]}
    assert got["receipt"]["operator_entries"] == [{"id": "urn:sb:test:operator-a"}, {"id": "urn:sb:test:operator-b", "freshness_s": 120}]
    out_ = accepted(67, "A check-out is accepted")
    assert out_["receipt"] == {"lease_until": T, "operators": [], "versions": [{"core": "0.0", "status": "preferred"}]}
    # SB-1320: a deprecated version is listed with its sunset.
    assert accepted(73, "deprecated version whose sunset has not passed")["receipt"]["versions"][1] == {
        "core": "0.0", "status": "deprecated", "sunset": T + 3600}


def test_endpoints_changed():
    # SB-0580, SB-0581.
    to_last_used = accepted(75, "endpoint last used with success")["fault_reports"]
    assert to_last_used == [{"code": "endpoints-changed", "to": "https://ois-x-backup.example.test/statebridge/v0/fault-reports",
                             "endpoints": ["https://ois-x-backup.example.test", "https://ois-x-new.example.test", "https://ois-x.example.test"]}]
    to_first = accepted(76, "no endpoint was used with success")["fault_reports"]
    assert [r["to"] for r in to_first] == ["https://ois-x-backup.example.test/statebridge/v0/fault-reports"]
    for n, fragment in [(77, "only drops an endpoint"), (78, "brings back an endpoint"), (79, "holds no earlier check-in")]:
        assert accepted(n, fragment)["fault_reports"] == []


def test_receipt_checks():
    fault = lambda n, f: out(n, f)  # noqa: E731
    assert fault(80, "signed by the client, bound")["outcome"] == "accepted"
    base = "https://client-v.example.test/statebridge/v0/fault-reports"
    for n, f, code in [(81, "signature does not verify", "signature-invalid"), (82, "expired certificate", "signature-invalid"),
                       (83, "another client than the one checked in", "signer-mismatch"),
                       (84, "by its ID", "request-mismatch"), (85, "by its hash", "request-mismatch"),
                       (86, "addressed to another OIS", "request-mismatch")]:
        assert fault(n, f) == {"outcome": "discarded", "fault_report": {"code": code, "to": base}}
    assert fault(87, "base has a path")["fault_report"]["to"] == "https://client-v.example.test/sb/statebridge/v0/fault-reports"


def test_receipt_certificate_through_a_listed_ca():
    # SB-0566, SB-0247: the signer’s certificate must run through a CA that the OIS’s list names for the client.
    base = "https://client-v.example.test/statebridge/v0/fault-reports"
    assert out(100, "names another CA than the one that issued") == {
        "outcome": "discarded", "fault_report": {"code": "signature-invalid", "to": base}}
    assert out(80, "signed by the client, bound")["outcome"] == "accepted"


V, W = "urn:sb:test:client-v", "urn:sb:test:client-w"
ADDR_V = "https://client-v.example.test/statebridge/v0/check-ins"
ADDR_VB = "https://client-v-b.example.test/statebridge/v0/check-ins"


def test_plan_one_check_in_per_client():
    # SB-0574: two lists, one check-in, both addresses.
    got = out(90, "two check-in addresses")
    assert [c["client"] for c in got["check_ins"]] == [V]
    assert got["check_ins"][0]["addresses"] == [ADDR_VB, ADDR_V]
    assert got["check_ins"][0]["operators"] == ["urn:sb:test:operator-a", "urn:sb:test:operator-b"]


def test_plan_regions_by_assignment():
    # SB-0537: State B’s claim to XAAA, which the map assigns to State A, triggers nothing.
    got = out(89, "assigns to the other state")
    assert [c["client"] for c in got["check_ins"]] == [W]


def test_plan_check_out():
    # SB-0577.
    assert out(93, "has no traffic left")["check_outs"] == [V]
    assert out(93, "has no traffic left")["check_ins"] == []
    got = out(94, "no longer named")
    assert got["check_outs"] == [V] and [c["client"] for c in got["check_ins"]] == [W]
    got = out(95, "still owed a check-in")
    assert got["check_outs"] == [] and [c["client"] for c in got["check_ins"]] == [V]


def test_plan_compliance_and_version():
    # SB-0430, SB-1321, SB-0544.
    assert all(c["compliance"] for c in out(96, "warn")["check_ins"])
    assert all(c["compliance"] for c in out(97, "required")["check_ins"])
    assert not any(c["compliance"] for c in out(88, "regions have none")["check_ins"])
    v = {c["client"]: c["version"] for c in out(98, "newest listed version")["check_ins"]}
    assert v[V] == {"core": "0.0"}
    assert [c["operators"] for c in out(91, "operator with no traffic")["check_ins"]] == [["urn:sb:test:operator-a"]]
    assert [c["client"] for c in out(92, "cooperative zone")["check_ins"]] == [W]
