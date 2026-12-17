"""The versions suite (spec/test-vectors/suites/ver), against statements of section 13 written here.

Each test reads vectors of TV-VER by ID, with a fragment of the title as a guard against renumbering, and checks them
against the requirements, not against the vectors' own expected outcomes. A control (the same input with the one thing
that is wrong put right) shows that each refusal comes from that thing alone. A mutation, applied by monkeypatching
inside the test run, shows that the test can turn red.
"""
from __future__ import annotations

import copy
import json

import pytest

from conftest import REPO
from protocol_helpers import VREL, copy_tree
from sbtools.generate import generate, write
from sbtools import schemas as schemas_mod
from sbtools import jws
from sbtools.verifier import DISPATCH, compute

SUITE = REPO / VREL / "suites" / "ver"
FUTURE = {"note": "a field a later minor adds"}


CASES = REPO / VREL / "suites" / "ver" / "cases.json"


def vec(n: int, fragment: str) -> dict:
    v = json.loads((SUITE / f"TV-VER-{n:03d}.json").read_text(encoding="utf-8"))
    assert fragment in v["title"], f"TV-VER-{n:03d} is {v['title']!r}"
    return v


# Controls: each is a case of the suite with the one thing that is wrong put right, as (case number, edit of the case).
def _put_object(case):
    case["request"]["set"]["sb_ver"] = {"core": "0.0"}


def _drop_future_field(case):
    side = "response" if case["kind"] == "area-answer" else "request"
    del case[side]["set"]["future_field"]


def _real_list(case):
    case["request"] = {"fixture": "authority-a-revocations-32"}


def _plain_authorizations(case):
    case["request"]["set"]["authorizations"] = ["$jws:C1", "$jws:D1"]


def _no_profile(case):
    del case["request"]["set"]["sb_ver"]


CONTROLS = {1: _drop_future_field, 2: _drop_future_field, 3: _drop_future_field, 4: _plain_authorizations,
            5: _put_object, 6: _put_object, 7: _real_list, 8: _real_list, 11: _no_profile, 12: _no_profile}


@pytest.fixture(scope="module")
def controls(tmp_path_factory):
    """Computed outcomes of the controls, built in a copy of the repository: {case number: outcome}."""
    kit = copy_tree(tmp_path_factory.mktemp("ver") / "repo")
    path = kit / VREL / "suites" / "ver" / "cases.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    for n, edit in CONTROLS.items():
        c = copy.deepcopy(data["cases"][n - 1])
        c["id"] = f"TV-VER-{100 + n:03d}"
        edit(c)
        data["cases"].append(c)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    write(generate(kit), kit)
    return {n: compute(json.loads((kit / VREL / "suites" / "ver" / f"TV-VER-{100 + n:03d}.json").read_text(encoding="utf-8")), kit)
            for n in CONTROLS}


def close_message_schemas(monkeypatch):
    """Mutation: the schemas of messages forbid a field they do not name (what SB-1303 rules out)."""
    original = schemas_mod.Schemas.errors

    def errors(self, rel, instance):
        found = original(self, rel, instance)
        if rel.startswith("messages/") and isinstance(instance, dict):
            known = self.files[rel].get("properties", {})
            if rel != "messages/authorization.json" and any(k not in known for k in instance):
                found = found + ["additional property"]
        return found

    monkeypatch.setattr(schemas_mod.Schemas, "errors", errors)


@pytest.mark.parametrize("n,fragment", [(1, "query with a field"), (2, "check-in with a field"), (3, "answer with a field")])
def test_unknown_field_ignored(n, fragment, controls, monkeypatch):
    # SB-1303. Mutation: the message schemas forbid additional properties, and the vector's outcome changes.
    v = vec(n, fragment)
    got = compute(v, REPO)
    assert got["outcome"] == "accepted"
    assert got == controls[n], "the message with the field gives the outcome of the message without it"
    if v["kind"] == "area-answer":
        # The client verifier reads no schema of an answer (a gap, reported), so the mutation wraps its entry point.
        real = DISPATCH[("client", "area-answer")]
        monkeypatch.setitem(DISPATCH, ("client", "area-answer"), lambda vector, h: (
            {"outcome": "discarded"} if "future_field" in jws.parse(vector["input"]["response"]["body"]).claims
            else real(vector, h)))
    else:
        close_message_schemas(monkeypatch)
    assert compute(v, REPO) != got


def test_unknown_claim_in_an_authorization_is_rejected_by_name(controls):
    # SB-1303's exception, SB-0342: the field a message ignores is named and rejected in a credential.
    got = compute(vec(4, "claim the schema does not name"), REPO)
    assert got["outcome"] == "refused" and (got["status"], got["code"], got["gate"]) == (403, "credential-invalid", 7)
    first = got["rejected"][0]
    assert (first["reason"], first["claim"], first["sb_ver"]) == ("unknown-claim", "future_claim", {"core": "0.0"})
    assert controls[4]["outcome"] == "accepted"


@pytest.mark.parametrize("n,fragment", [(5, "query whose sb_ver is a string"), (6, "check-out whose sb_ver is a string"),
                                        (7, "copy of a list whose sb_ver"), (8, "first copy of a list")])
def test_string_sb_ver_is_the_only_defect(n, fragment, controls):
    # SB-1310. With sb_ver an object the same input passes, so the string is the one defect.
    got = compute(vec(n, fragment), REPO)
    assert got["outcome"] in ("refused", "kept", "absent"), got
    assert controls[n]["outcome"] in ("accepted", "used"), controls[n]


def test_string_in_a_compliance_certificate_costs_the_check_in_its_list():
    # SB-0421 with SB-1310. TV-VER-010, with CC1 itself, is allowed by list 14; the string copy is not.
    bad, control = vec(9, "string does not count"), vec(10, "Control")
    got, ok = compute(bad, REPO), compute(control, REPO)
    assert ok["outcome"] == "accepted" and ok["allowed_by"] == [{"issuer": "urn:sb:test:authority-a", "seq": 14}]
    assert (got["outcome"], got["status"], got["code"], got["step"]) == ("refused", 403, "ois-not-authorized", 6)
    assert bad["context"] == control["context"]


@pytest.mark.parametrize("n,fragment,where", [(11, "query written under a profile", "gate"),
                                              (12, "check-in written under a profile", "step")])
def test_profile_is_a_version_the_receiver_does_not_know(n, fragment, where, controls):
    # SB-0631 (decision 0010), SB-0554: core 0.0 with a profile is not a version supported; only the core is listed.
    got = compute(vec(n, fragment), REPO)
    assert (got["status"], got["code"], got["signed"], got[where]) == (400, "unsupported-version", False, 2)
    assert got["versions"] == [{"core": "0.0"}]
    assert controls[n]["outcome"] == "accepted"


def test_core_minor_list_used():
    # SB-0527: the major is what counts.
    got = compute(vec(13, "core 0.1"), REPO)
    assert got["outcome"] == "used" and got["held"]["seq"] == 32
