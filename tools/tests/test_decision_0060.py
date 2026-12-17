"""Decision 0060: an authorization names no boundary-map version; receivers retire old versions.

Each `check_*` function states, from the decision and the requirements it amends (SB-0306, SB-0342, SB-0668, SB-0536,
SB-0667, SB-0325, SB-0657), what the verifier or the schema must do for some vectors, written from the rule and from the
test world (State A's statement pins bm-1 and bm-0 at the hashes the receiver configured; XAAA, XAAB and XAAC are State A's
regions, 0 to 2 N and 0 to 4 E, 2 to 4 N and 0 to 2 E), not from what the verifier prints. A test runs it on the real code;
the table of mutations runs it on a mutant, and the check must fail.
"""
from __future__ import annotations

import copy
import json

import pytest

from conftest import REPO
from protocol_helpers import VREL
from sbtools import schemas as schemas_mod
from sbtools.ids import det_uuid
from sbtools.verifier import areas, compute, held as held_mod, ois

VEC = REPO / VREL / "suites"
FIX = REPO / VREL / "fixtures"
F = lambda n: det_uuid("flight:" + n)  # noqa: E731
J = lambda n: det_uuid(n)  # noqa: E731


def run(suite: str, n: int) -> dict:
    v = json.loads((VEC / suite / f"TV-{suite.upper()}-{n:03d}.json").read_text(encoding="utf-8"))
    return compute(v, REPO)


def _errors(instance: object) -> list[str]:
    return schemas_mod.Schemas(REPO).errors("messages/authorization.json", instance)


def _credential_claims() -> dict:
    return json.loads((FIX / "authorizations" / "C1.claims.json").read_text(encoding="utf-8"))


# ------------------------------------------------------------------------------------------------------- mutants
def _map_version_back_in_schema(mp):
    """The schema as it was before the decision: `airspace` has the property `boundary_map`."""
    original = schemas_mod.Schemas.__init__

    def init(self, root):
        original(self, root)
        airspace = self.files["messages/authorization.json"]["properties"]["airspace"]
        airspace["properties"]["boundary_map"] = {"$ref": "../common/boundary-map-version.json"}

    mp.setattr(schemas_mod.Schemas, "__init__", init)
    return {}


def _version_required(mp):
    """The test the decision removes, put back: an authorization with no `boundary_map` is boundary-map-unknown."""
    original = ois.examine

    def examine(held, index, compact):
        a = original(held, index, compact)
        if a.valid and "boundary_map" not in a.claims["airspace"]:
            a.fail("boundary-map-unknown")
        return a

    mp.setattr(ois, "examine", examine)
    return {}


def _any_pin_counts(mp):
    """A statement's pin counts whatever its hash."""
    mp.setattr(held_mod.Held, "counting_pins", lambda self, statement: [m["version"] for m in statement["boundary_maps"]])
    return {}


def _absent_region_stays_usable(mp):
    """A region the version read does not hold is taken as the state's own, so it is neither cut nor warned."""
    def usable(authority, bmap, code):
        return [r["region"] for r in authority["regions"]
                if r.get("basis") == "ats" and bmap.state_of(r["region"]) in (code, None) and ("cap" not in r or "positions" in r["cap"])]

    mp.setattr(areas, "usable_regions", usable)
    return {}


# ----------------------------------------------------------------------------------------------------- the checks
def check_schema_refuses_a_map_version_in_airspace(**_):
    """Rule 1: an authorization's airspace names regions and polygons only. The claims of the credential C1 are valid; the
    same claims with `airspace.boundary_map` are not, and neither are claims with another member."""
    claims = _credential_claims()
    assert "boundary_map" not in claims["airspace"], "the credential no longer names a version"
    assert _errors(claims) == []
    with_version = copy.deepcopy(claims)
    with_version["airspace"]["boundary_map"] = "bm-1"
    assert _errors(with_version), "an authorization that carries airspace.boundary_map is refused"
    assert _errors({**claims, "airspace": {"regions": ["XAAA"], "zone": 1}}), "airspace is closed to any other member"


def check_ois_names_the_map_version_as_an_unknown_claim(**_):
    """Rule 1, SB-0342 (TV-AUTH-031, TV-AUTH-022): a credential, or a delegation, that still carries `airspace.boundary_map`
    gets the sub-reason unknown-claim, naming the claim as `airspace.boundary_map` and the sb_ver; the delegation D1 carried
    beside it, under no valid credential, is no-valid-parent. A derived authorization keeps the jti of its source."""
    named = {"reason": "unknown-claim", "claim": "airspace.boundary_map", "sb_ver": {"core": "0.0"}}
    credential = run("auth", 31)
    assert credential["outcome"] == "refused" and credential["code"] == "credential-invalid"
    assert credential["rejected"] == [{"index": 0, "jti": J("C1"), **named},
                                      {"index": 1, "jti": J("D1"), "reason": "no-valid-parent"}]
    assert run("auth", 22)["rejected"] == [{"index": 0, "jti": J("D1"), **named}]


def check_chain_without_a_version_counts(**_):
    """Rule 2 (TV-AQ-001): the credential C1 and the delegation D1 name no version. State A's statement pins bm-1 first, the
    request names bm-1, so the chain is read in bm-1 and counted: XAAA and XAAB, with F1 (1.0 N, 1.0 E) returned and F2, F3
    (in XAAC) and F4 (operator B's, in XAAB, which the item XAAA leaves out) not."""
    out = run("aq", 1)
    assert out["outcome"] == "accepted" and out["warnings"] == []
    assert out["chains"] == [{"authorizations": [J("C1"), J("D1")], "regions": ["XAAA", "XAAB"], "capped": [], "boundary_map": "bm-1"}]
    assert out["accepted"] == [{"jti": J("C1"), "exp": 1793923200}, {"jti": J("D1"), "exp": 1795132800}]
    assert out["flights"] == [F("F1")]
    for name in ("C1", "D1"):
        claims = json.loads((FIX / "authorizations" / f"{name}.claims.json").read_text(encoding="utf-8"))
        assert "boundary_map" not in claims["airspace"]


def check_statement_with_no_counting_pin(**_):
    """Rule 3, SB-0668, SB-0536 (TV-AQ-044, TV-AUTH-021, TV-AUTH-020): State B pins bm-1 at the hash of bm-0, which is not
    the hash the receiver configured for bm-1, and pins nothing else: its credential CB2 is boundary-map-unknown and its
    delegation D5 has no valid parent, while State A's chain is counted. Likewise State A's credential C1 in TV-AUTH-021,
    though its series is withdrawn (the pin is checked before the withdrawal); and in TV-AUTH-020 the credential that
    outlives its signer is outlives-signer first (the date checks come before the pin)."""
    out = run("aq", 44)
    assert out["outcome"] == "accepted"
    assert [c["authorizations"] for c in out["chains"]] == [[J("C1"), J("D1")]]
    assert out["warnings"] == [
        {"code": "credential-rejected", "index": 2, "jti": J("CB2"), "reason": "boundary-map-unknown"},
        {"code": "credential-rejected", "index": 3, "jti": J("D5"), "reason": "no-valid-parent"}]
    assert run("auth", 21)["rejected"] == [{"index": 0, "jti": J("C1"), "reason": "boundary-map-unknown"}]
    assert run("auth", 20)["rejected"] == [{"index": 0, "jti": J("C1-long"), "reason": "outlives-signer"},
                                           {"index": 1, "jti": J("D1"), "reason": "no-valid-parent"}]


def check_region_absent_from_the_version_read(**_):
    """Section 5 and SB-0325, SB-0657 (TV-AQ-148): State A's statement pins only bm-3, a version without XAAC, though the
    statement still lists XAAC and the credential CD names XAAA, XAAB and XAAC. A region counts only where the version
    read assigns it to the state, so the chain grants XAAA and XAAB, XAAC is cut and warned as capped, naming CD, and the
    flights in XAAC (F2 at 2.5 N, F3 at 3.7 N) are not returned, as bm-1 would have returned them."""
    out = run("aq", 148)
    assert out["outcome"] == "accepted"
    assert out["chains"] == [{"authorizations": [J("CD")], "regions": ["XAAA", "XAAB"], "capped": ["XAAC"], "boundary_map": "bm-3"}]
    assert out["warnings"] == [{"code": "region-dropped", "reason": "capped", "region": "XAAC", "jti": J("CD")}]
    assert out["flights"] == [F("F1"), F("F4")]


CHECKS = [check_schema_refuses_a_map_version_in_airspace, check_ois_names_the_map_version_as_an_unknown_claim,
          check_chain_without_a_version_counts, check_statement_with_no_counting_pin, check_region_absent_from_the_version_read]


@pytest.mark.parametrize("check", CHECKS, ids=lambda c: c.__name__)
def test_the_check_holds_on_the_real_verifier(check):
    check()


# ----------------------------------------------------------------------------------------------------- mutations
MUTATIONS = {
    "the property is back in the schema: the schema": (check_schema_refuses_a_map_version_in_airspace, _map_version_back_in_schema),
    "the property is back in the schema: TV-AUTH-031 and TV-AUTH-022": (check_ois_names_the_map_version_as_an_unknown_claim, _map_version_back_in_schema),
    "an authorization with no boundary_map is refused": (check_chain_without_a_version_counts, _version_required),
    "a pin counts whatever its hash": (check_statement_with_no_counting_pin, _any_pin_counts),
    "an absent region is taken as the state's own": (check_region_absent_from_the_version_read, _absent_region_stays_usable),
}


@pytest.mark.parametrize("name", list(MUTATIONS))
def test_mutation_turns_the_check_red(name, monkeypatch):
    check, apply = MUTATIONS[name]
    kwargs = apply(monkeypatch)
    with pytest.raises(AssertionError):
        check(**kwargs)
