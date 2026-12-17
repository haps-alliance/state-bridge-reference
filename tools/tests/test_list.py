"""List trust and the checks of a new copy: the lists suite's verifier (tools/sbtools/verifier/lists.py).

Each test is written from the requirements it names, and the vectors of the suite it reads were written from them
too. The mutation that must turn each one red is named in its docstring.
"""
from __future__ import annotations

import copy
import json

from conftest import REPO
from protocol_helpers import VREL
from sbtools.verifier import compare, compute, held as _held, lists

SUITES = REPO / VREL / "suites"
VECTORS = REPO / VREL


def vector(n: int) -> dict:
    return json.loads((SUITES / "list" / f"TV-LIST-{n:03d}.json").read_text(encoding="utf-8"))


def aq(n: int) -> dict:
    return json.loads((SUITES / "aq" / f"TV-AQ-{n:03d}.json").read_text(encoding="utf-8"))


def outcome(n: int) -> dict:
    return compute(vector(n), REPO)


def held_of(v: dict) -> _held.Held:
    return _held.load(v, REPO)


def text(rel: str) -> str:
    return (VECTORS / rel).read_text(encoding="ascii").strip()


def ident(issuer: str, kind: str, seq: int) -> dict:
    return {"issuer": issuer, "list": kind, "seq": seq}


A, B, E = "urn:sb:test:authority-a", "urn:sb:test:authority-b", "urn:sb:test:entity-e"


def test_forged_list_not_held():
    """Mutation: load_held keeps lists by their `iss` again (in `keep`, the signer check is skipped and the claims
    are taken as parsed)."""
    v = aq(1)
    assert compute(v, REPO)["outcome"] == "accepted"
    forged = "fixtures/derived/list/clients-13-by-b.jws"  # iss Authority A, signed by Authority B's key
    h = held_of(v)
    assert lists.load_held(h, [text(forged)]) == []
    assert [c["seq"] for c in lists.load_held(h, [text("fixtures/lists/authority-a-clients-12.jws")])] == [12]
    v["context"]["lists"][0] = forged
    got = compute(v, REPO)
    # The client is unknown at gate 3 (SB-0640): nothing State A could have listed counts.
    assert (got["outcome"], got["status"], got["code"], got["gate"]) == ("refused", 401, "unauthenticated", 3)


def test_authority_list_through_the_states_cas():
    """Mutation: the held statement's `ca` is passed as the named CAs in place of `state.cas` (in `_candidates`)."""
    for n in (2, 3):  # authority-a-forged signs State A's list; the second adds State B's CA to State A's statement
        got = outcome(n)
        assert (got["outcome"], got["reason"]) == ("kept", "signer"), n
        assert got["held"] == ident(A, "data-clients", 12)
    # The statement of vector 3 really names State B's CA, so a receiver reading the statement would accept.
    h = held_of(vector(3))
    assert any("State B" in name for name in h.statements[A]["ca"])


def test_entity_list_in_each_listing_terms():
    """Mutation: one answer for all listings (in `_candidates`, `listed_by` is ignored, so State A's listing
    answers for State B's)."""
    assert outcome(5)["outcome"] == "used"  # State A's listing names its own CA for Entity E
    got = outcome(6)  # State B's names its own: the same copy, refused
    assert (got["outcome"], got["reason"], got["held"]) == ("absent", "signer", None)
    # Held as a whole, the list counts when some trusted listing accepts it (decision 0042).
    listings = [text("fixtures/lists/authority-a-clients-12.jws"), text("fixtures/derived/list/authority-b-clients-4-ca-b.jws")]
    h = held_of(vector(6))
    held = lists.load_held(h, [*listings, text("fixtures/derived/list/entity-e-revocations-5.jws")])
    assert [(c["iss"], c["seq"]) for c in held if c["iss"] == E] == [(E, 5)]
    # Signed through State B's CA: State A's listing does not name it for the entity, State B's does.
    under_b = text("fixtures/derived/list/entity-e-revocations-5-under-b.jws")
    assert [c for c in lists.load_held(h, [listings[0], under_b]) if c["iss"] == E] == []
    assert [c["seq"] for c in lists.load_held(h, [*listings, under_b]) if c["iss"] == E] == [5]
    assert outcome(4)["reason"] == "signer"


def test_tester_list_through_a_named_ca():
    """Mutation: the tester's CAs are not applied (in `_candidates`, `t["ca"]` replaced by None as the named CAs)."""
    assert outcome(7)["reason"] == "signer"
    assert outcome(8)["outcome"] == "used"
    assert vector(7)["role"] == "client"


def test_sequence_must_rise():
    """Mutation: `<=` becomes `<` in compute_list's sequence test."""
    equal, lower, higher = outcome(9), outcome(10), outcome(12)
    assert (equal["outcome"], equal["reason"], equal["held"]) == ("kept", "sequence", ident(A, "revocations", 31))
    assert (lower["outcome"], lower["reason"], lower["held"]) == ("kept", "sequence", ident(A, "revocations", 32))
    assert (higher["outcome"], higher["held"]) == ("used", ident(A, "revocations", 32))


def test_failed_copy_keeps_the_held_one():
    """Mutation: held is cleared on failure (the kept outcome carries `held: None`)."""
    for n, reason, kept in ((1, "signer", ident(A, "data-clients", 12)), (11, "signer", ident(A, "revocations", 31)),
                            (13, "version", ident(A, "revocations", 31)), (24, "address", ident(A, "revocations", 31)),
                            (25, "form", ident(A, "revocations", 31)), (26, "schema", ident(A, "revocations", 31)),
                            (32, "issuer", ident(E, "revocations", 4)), (33, "kind", ident(A, "data-clients", 12))):
        got = outcome(n)
        assert (got["outcome"], got["reason"], got["held"]) == ("kept", reason, kept), n


def test_compromise_date():
    """Mutation: the date is compared the wrong way (`fetched_at >= r.invalidity` becomes `<=`)."""
    before, after, undated = outcome(17), outcome(18), outcome(19)
    assert (before["outcome"], before["held"]) == ("kept", ident(A, "revocations", 31))
    assert (after["outcome"], after["reason"], after["held"]) == ("absent", "signer-revoked", None)
    assert (undated["outcome"], undated["reason"], undated["held"]) == ("absent", "signer-revoked", None)
    # The same copy, fetched a second before the date the entry gives (08:00Z, 21600 s before T), is kept; a second
    # after it, dropped.
    v = vector(17)
    for fetched_at, want in ((v["time"] - 21600 - 1, "kept"), (v["time"] - 21600 + 1, "absent")):
        w = copy.deepcopy(v)
        w["context"]["held_copies"][0]["fetched_at"] = fetched_at
        assert compute(w, REPO)["outcome"] == want, fetched_at


def test_hold_counts_as_revoked():
    """Mutation: a CRL entry with the reason certificate hold is left out when the signer's CRL status is read
    (in `_check_signer`, the entry is skipped)."""
    got = outcome(20)
    assert (got["outcome"], got["reason"], got["held"]) == ("absent", "signer-revoked", None)


def test_signer_expired():
    """Mutation: the expiry of the signer's certificate is ignored (in `_signer_over_time`)."""
    gone, again = outcome(15), outcome(16)
    assert (gone["outcome"], gone["reason"], gone["held"]) == ("absent", "signer-expired", None)
    assert (again["outcome"], again["held"]) == ("used", ident(A, "revocations", 32))


def test_expiry_leeway_on_a_failed_fetch():
    """Mutation: the leeway is dropped (in `_expired`, `+ LEEWAY` removed)."""
    assert (outcome(21)["outcome"], outcome(21)["reason"]) == ("kept", "fetch-failed")
    assert (outcome(22)["outcome"], outcome(22)["reason"], outcome(22)["held"]) == ("absent", "expired", None)
    assert (outcome(23)["outcome"], outcome(23)["held"]) == ("kept", ident(A, "data-clients", 12))


def test_core_major():
    """Mutation: any field the receiver does not know refuses the copy (in `_examine`, the schema check is made to
    fail on `future_field`)."""
    assert (outcome(13)["outcome"], outcome(13)["reason"]) == ("kept", "version")
    assert outcome(14)["outcome"] == "used"
    h = held_of(vector(14))
    assert lists._core_supported(h, {"core": "0.9"}) and not lists._core_supported(h, {"core": "1.0"})
    claims = json.loads((VECTORS / "fixtures/derived/list/revocations-32-future.claims.json").read_text(encoding="utf-8"))
    assert "future_field" in claims and "xx-future" in claims["sb_ver"]["profiles"]


def test_address_rule():
    """Mutation: the scheme is not checked (in `_https`)."""
    assert (outcome(24)["outcome"], outcome(24)["reason"]) == ("kept", "address")
    assert lists._https("https://state-a.example.test/revocations.jws")
    assert lists._https("https://state-a.example.test:8443/revocations.jws")  # SB-0547: other ports under test anchors
    assert not lists._https("http://state-a.example.test/revocations.jws")
    assert not lists._https("ftp://state-a.example.test/revocations.jws") and not lists._https("https:///x")
    v = vector(34)  # a boundary-map file from an http address
    v["input"]["fetched_from"] = v["input"]["fetched_from"].replace("https:", "http:")
    assert compute(v, REPO) == {"outcome": "absent", "reason": "address", "held": None}


def test_boundary_map_hash():
    """Mutation: the pin is compared without the configured hash (in compute_boundary_map, `== held.map_hashes...`
    removed) turns vector 37 red."""
    used = outcome(34)
    assert used["outcome"] == "used" and used["held"]["version"] == "bm-1"
    v = vector(34)
    v["input"]["body"] = v["input"]["body"].replace("XAAA", "XAAX", 1)  # one byte changed
    assert compute(v, REPO) == {"outcome": "absent", "reason": "hash", "held": None}
    for n in (35, 37):
        assert outcome(n) == {"outcome": "absent", "reason": "hash", "held": None}, n


def test_map_judged_by_hash_not_address():
    """Mutation: the pins are filtered by `url == fetched_from` in compute_boundary_map. Vector 36 fetches the common
    bm-1 file from State B's address, which only State B's pin (at another hash) names; State A's pin matches the
    hash (SB-0526, SB-0536; decision 0034 point 2: hosting confers no trust)."""
    got = outcome(36)
    assert got["outcome"] == "used" and got["held"]["version"] == "bm-1"
    assert vector(36)["input"]["fetched_from"] == "https://state-b.example.test/boundary-maps/bm-1.json"


def test_signer_keyed_on_the_issuer_fetched_as():
    """Mutation: the candidates (and the certificate's participant) keyed on `claims["iss"]` in `_signer_of`, not on
    the issuer the copy is fetched as. Vector 32 names Entity F but is fetched as Entity E's list, signed by Entity E:
    its signer passes for Entity E (SB-0523), and only the issuer check fails (SB-0535)."""
    v = vector(32)
    h = held_of(v)
    parsed = lists.jws.parse(v["input"]["body"])
    assert parsed.claims["iss"] == "urn:sb:test:entity-f"
    signer = lists._signer_of(h, parsed, E, "revocations", lists._data_client_lists(h), A)
    assert signer.ok
    assert outcome(32)["reason"] == "issuer"


def test_the_derived_lists_are_what_the_cases_say():
    """The fixtures the cases lean on: the wrong signers are the wrong signers, so a reason is not by accident."""
    def signer_of(rel: str) -> str:
        return lists.jws.parse(text(rel)).header["x5c"][0]

    by_b = signer_of("fixtures/derived/list/clients-13-by-b.jws")
    own = signer_of("fixtures/lists/authority-b-clients-5.jws")
    assert by_b == own  # Authority B's certificate signs the list that names Authority A
    claims = json.loads((VECTORS / "fixtures/derived/list/clients-13-by-b.claims.json").read_text(encoding="utf-8"))
    assert claims["iss"] == A


def test_every_vector_still_agrees():
    """The regression proof: with load_held checking signatures, every vector of every suite in the tree still agrees."""
    manifest = json.loads((VECTORS / "manifest.json").read_text(encoding="utf-8"))
    assert {"aq", "list"} <= {m["suite"] for m in manifest["vectors"]}
    for entry in manifest["vectors"]:
        v = json.loads((VECTORS / entry["file"]).read_text(encoding="utf-8"))
        assert compare(v["expected"], compute(v, REPO)) == [], v["id"]
