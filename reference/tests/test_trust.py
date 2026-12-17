"""What a receiver holds of the lists and the boundary map (section 5), on the test world of the vectors."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from conftest import VECTORS, fixture_claims, fixture_text, identity, keys_of, root_crl_revoking_the_state_a_ca

from sbref import authz, jose, params, payloads
from sbref.conformance.context import load_holdings
from sbref.maps import read_map
from sbref.ois import area as areas
from sbref.state import HeldFile, Holdings
from sbref.trust import LIST_TYP, Trust, address_ok

AUTHORITY_A = "urn:sb:test:authority-a"
AUTHORITY_B = "urn:sb:test:authority-b"
ENTITY_E = "urn:sb:test:entity-e"
CLIENT_V = "urn:sb:test:client-v"
STATE_A_CA = "CN=TEST-ONLY State A Issuing CA,O=State A TEST,C=XA"
CLIENTS_ADDRESS = "https://state-a.example.test/clients.jws"
REVOCATIONS_ADDRESS = "https://state-a.example.test/revocations.jws"
EXPIRED_KEY_NOT_AFTER = 1793404800  # 2026-10-31T00:00:00Z, the end of the certificate named authority-a-expired
INVALIDITY_DATE = 1793606400  # 2026-11-02T08:00:00Z, in the CRL entries that give one
REVOCATION_TIME = 1793617200  # 2026-11-02T11:00:00Z, of every entry of CRL 119 of the State A CA


def holdings_of(vector: str) -> Holdings:
    """The holdings a vector's context gives."""
    return load_holdings(json.loads((VECTORS / vector).read_text(encoding="utf-8")), VECTORS)


def base() -> Holdings:
    """The base world: State A and State B, their statements and lists, at the test world's time."""
    return holdings_of("suites/aq/TV-AQ-001.json")


def revoked_world() -> Holdings:
    """The world of TV-LIST-017: the CRL of the State A CA that revokes the keys of the derived copies."""
    return holdings_of("suites/list/TV-LIST-017.json")


def derived(name: str) -> str:
    """A list that the lists suite derives, by its file name."""
    return fixture_text(f"fixtures/derived/list/{name}.jws")


def standing_of(holdings: Holdings, name: str, fetched_at: int | None):
    """The standing of a derived copy of Authority A's revocation list, held since the time given."""
    trust = Trust(holdings, [HeldFile(derived(name), fetched_at)])
    copy = trust.held(AUTHORITY_A, "revocations")
    assert copy is not None and copy.raw == derived(name) and copy.fetched_at == fetched_at
    return trust.standing(copy)


def test_what_counts_in_the_base_world() -> None:
    trust = Trust(base())
    assert trust.statement(AUTHORITY_A).seq == 7
    assert trust.client_list(AUTHORITY_A).seq == 12
    assert trust.authority_revocations(AUTHORITY_A).seq == 31
    assert trust.entity_revocations(AUTHORITY_A, ENTITY_E).seq == 4
    assert trust.state_of(AUTHORITY_A).code == "xa"
    assert trust.entity_entry(AUTHORITY_A, ENTITY_E)["id"] == ENTITY_E
    assert trust.tester_entry(AUTHORITY_A, "urn:sb:test:tester-t")["id"] == "urn:sb:test:tester-t"
    nobody = "urn:sb:test:authority-z"
    assert trust.state_of(nobody) is None
    assert trust.statement(nobody) is None
    assert trust.client_list(nobody) is None
    assert trust.authority_revocations(nobody) is None
    assert trust.entity_entry(nobody, ENTITY_E) is None
    assert trust.entity_revocations(nobody, ENTITY_E) is None
    assert trust.entity_clients(nobody, ENTITY_E) is None
    assert trust.tester_entry(nobody, "urn:sb:test:tester-t") is None
    assert trust.tester_revocations(nobody, "urn:sb:test:tester-t") is None
    assert trust.chain_map(nobody, None) is None
    assert trust.signer_demands(nobody, "authority-statement") is None
    assert trust.held(nobody, "authority-statement") is None


def test_listings_of_client_v() -> None:
    trust = Trust(base())
    listings = trust.listings(CLIENT_V)
    assert listings
    for listing in listings:
        current = trust.current_map(listing.authority)
        assert current.version == trust.statement(listing.authority).claims["boundary_maps"][0]["version"]
        assert all(current.assignment[region] == listing.state for region in listing.regions)
        assert listing.cas
        assert listing.signers and all(signer.ok for signer in listing.signers)
    through_a = [listing for listing in listings if listing.authority == AUTHORITY_A]
    assert len(through_a) == 1
    assert through_a[0].state == "xa" and through_a[0].entity is None and through_a[0].via is None
    assert through_a[0].source.seq == 12
    assert through_a[0].regions == ("XAAA", "XAAB", "XAAC")
    assert through_a[0].cas == (STATE_A_CA,)
    assert through_a[0].min_level is None and through_a[0].ois_policy == {"compliance": "none", "blocked": []}
    assert trust.listings("urn:sb:test:nobody") == ()


def test_listing_through_an_entity_client_list() -> None:
    held = [
        HeldFile(fixture_text("fixtures/lists/authority-b-clients-6.jws")),
        HeldFile(fixture_text("fixtures/lists/entity-e-clients-1.jws")),
    ]
    trust = Trust(base(), held)
    through_e = [listing for listing in trust.listings(CLIENT_V) if listing.entity == ENTITY_E]
    assert len(through_e) == 1
    listing = through_e[0]
    assert (listing.authority, listing.state) == (AUTHORITY_B, "xb")
    assert listing.source.kind == "entity-clients" and listing.via.seq == 6
    assert listing.regions == ("XBBA",)
    assert listing.cas == (STATE_A_CA,)
    assert len(listing.signers) == 2
    # State A's list names the entity and no client list for it (decision 0043): no listing through it there.
    assert trust.entity_clients(AUTHORITY_A, ENTITY_E) is None
    assert trust.entity_clients(AUTHORITY_B, ENTITY_E).seq == 1


def test_regions_outside_the_state_are_ignored() -> None:
    trust = Trust(base())
    claims = json.loads((VECTORS / "fixtures/lists/authority-a-clients-12.claims.json").read_text(encoding="utf-8"))
    claims["seq"] = 13
    entry = next(client for client in claims["clients"] if client["id"] == CLIENT_V)
    entry["regions"].append("XBBA")
    assert trust.current_map(AUTHORITY_A).assignment["XBBA"] == "xb"
    key, x5c = keys_of(AUTHORITY_A)
    offered = trust.offer(CLIENTS_ADDRESS, AUTHORITY_A, "data-clients", jose.sign(claims, LIST_TYP, key, x5c))
    assert offered.outcome == "used" and offered.held.seq == 13
    listing = next(found for found in trust.listings(CLIENT_V) if found.authority == AUTHORITY_A)
    assert listing.source.seq == 13
    assert "XBBA" in listing.entry["regions"]
    assert listing.regions == ("XAAA", "XAAB", "XAAC")


def test_regions_need_the_current_version() -> None:
    holdings = base()
    without = replace(holdings, boundary_maps={"bm-0": holdings.boundary_maps["bm-0"]})
    listing = next(found for found in Trust(without).listings(CLIENT_V) if found.authority == AUTHORITY_A)
    assert listing.regions == ()


def test_one_copy_per_issuer_and_kind() -> None:
    older = HeldFile(fixture_text("fixtures/lists/authority-a-revocations-31.jws"), 1793620000)
    newer = HeldFile(fixture_text("fixtures/lists/authority-a-revocations-32.jws"), 1793624400)
    for given in ([older, newer], [newer, older]):
        trust = Trust(base(), given)
        assert trust.held(AUTHORITY_A, "revocations").seq == 32
        assert trust.held(AUTHORITY_A, "revocations").fetched_at == 1793624400
        assert trust.authority_revocations(AUTHORITY_A).seq == 32
    # The base world names seq 31 with no fetch time: the same copy given with one keeps its fetch time.
    assert Trust(base()).held(AUTHORITY_A, "revocations").fetched_at is None
    assert Trust(base(), [older]).held(AUTHORITY_A, "revocations").fetched_at == 1793620000


def test_entity_list_in_each_listing_terms() -> None:
    holdings = holdings_of("suites/list/TV-LIST-006.json")
    for name, counts_under, fails_under in (
        ("entity-e-revocations-5", AUTHORITY_A, AUTHORITY_B),
        ("entity-e-revocations-5-under-b", AUTHORITY_B, AUTHORITY_A),
    ):
        trust = Trust(holdings, [HeldFile(derived(name), 1793624400)])
        copy = trust.held(ENTITY_E, "revocations")
        assert copy.seq == 5
        assert trust.standing(copy, counts_under).counts
        refused = trust.standing(copy, fails_under)
        assert not refused.counts and refused.reason == "signer" and "ca" in refused.signer.failures
        assert trust.entity_revocations(counts_under, ENTITY_E) is copy
        assert trust.entity_revocations(fails_under, ENTITY_E) is None
        assert not trust.standing(copy).counts  # read under no listing, nothing says who signs it


def test_held_copy_after_its_signer_expires() -> None:
    holdings = holdings_of("suites/list/TV-LIST-015.json")  # the base world, less Authority A's revocation list
    name, fetched_at = "revocations-31-expired-key", 1793399000
    before = standing_of(replace(holdings, now=EXPIRED_KEY_NOT_AFTER + 30), name, fetched_at)
    assert before.counts and before.reason is None and before.signer.ok
    after = standing_of(replace(holdings, now=EXPIRED_KEY_NOT_AFTER + 31), name, fetched_at)
    assert not after.counts and after.reason == "signer-expired" and after.signer.failures == {"dates"}
    assert standing_of(holdings, name, fetched_at).reason == "signer-expired"
    # SB-0532: the copy is held still, and the issuer's new copy, signed again with a higher seq, takes its place.
    trust = Trust(holdings, [HeldFile(derived(name), fetched_at)])
    assert trust.authority_revocations(AUTHORITY_A) is None and trust.held(AUTHORITY_A, "revocations").seq == 31
    again = fixture_text("fixtures/lists/authority-a-revocations-32.jws")
    assert trust.offer(REVOCATIONS_ADDRESS, AUTHORITY_A, "revocations", again).outcome == "used"
    assert trust.authority_revocations(AUTHORITY_A).seq == 32


@pytest.mark.parametrize(
    ("name", "fetched_at", "counts"),
    [
        ("revocations-31-compromised-key", INVALIDITY_DATE - 1, True),  # before the invalidity date
        ("revocations-31-compromised-key", INVALIDITY_DATE, False),
        ("revocations-31-compromised-key", REVOCATION_TIME - 1, False),
        ("revocations-31-compromised-key", None, False),  # no fetch time, no exception
        ("revocations-31-revoked-key", INVALIDITY_DATE - 1, False),  # key compromise, no date
        ("revocations-31-unreasoned-key", INVALIDITY_DATE - 1, False),  # no reason, no date
        ("revocations-31-superseded-key", REVOCATION_TIME - 1, True),  # before the revocation time
        ("revocations-31-superseded-key", REVOCATION_TIME, False),
        ("revocations-31-superseded-key", None, False),
        ("revocations-31-retired-key", REVOCATION_TIME - 1, True),
        ("revocations-31-retired-key", REVOCATION_TIME + 1, False),
        ("revocations-31-superseded-dated-key", INVALIDITY_DATE - 1, True),
        ("revocations-31-superseded-dated-key", REVOCATION_TIME - 1, False),  # the date given comes first
    ],
)
def test_held_copy_and_a_revoked_signer(name: str, fetched_at: int | None, counts: bool) -> None:
    standing = standing_of(revoked_world(), name, fetched_at)
    assert standing.counts is counts
    assert standing.reason == (None if counts else "signer-revoked")
    assert standing.signer.signer_revocation is not None


def test_a_revoked_signer_keeps_the_seq() -> None:
    trust = Trust(revoked_world(), [HeldFile(derived("revocations-31-revoked-key"), INVALIDITY_DATE - 1)])
    same = fixture_text("fixtures/lists/authority-a-revocations-31.jws")
    offered = trust.offer(REVOCATIONS_ADDRESS, AUTHORITY_A, "revocations", same)
    assert (offered.outcome, offered.reason, offered.held) == ("absent", "signer-revoked", None)
    assert offered.alert is None  # SB-0538: the same claims signed again, by another key, are no conflict
    assert trust.held(AUTHORITY_A, "revocations").raw == derived("revocations-31-revoked-key")
    newer = fixture_text("fixtures/lists/authority-a-revocations-32.jws")
    assert trust.offer(REVOCATIONS_ADDRESS, AUTHORITY_A, "revocations", newer).outcome == "used"


def test_held_copy_under_a_ca_whose_crl_is_past_its_grace() -> None:
    holdings = base()
    stale = replace(holdings, now=holdings.now + 3 * 86400, crls=holdings.crls)
    trust = Trust(stale)
    copy = trust.held(AUTHORITY_A, "data-clients")
    standing = trust.standing(copy)
    assert not standing.counts and standing.reason == "crl-stale"
    assert trust.client_list(AUTHORITY_A) is None and trust.held(AUTHORITY_A, "data-clients") is copy
    # SB-0254: a new copy under that CA is discarded as any other signer failure is.
    newer = fixture_text("fixtures/lists/authority-a-clients-13.jws")
    offered = trust.offer(CLIENTS_ADDRESS, AUTHORITY_A, "data-clients", newer)
    assert (offered.outcome, offered.reason) == ("absent", "crl-stale")
    assert Trust(replace(stale, lists=())).offer(CLIENTS_ADDRESS, AUTHORITY_A, "data-clients", newer).reason == "crl-stale"


def state_a_crl_revoking(serial: int, number: int) -> bytes:
    """A CRL of the State A CA, newer than the kit's, that revokes one serial (key compromise, no date) and is
    in date long after the test world's time."""
    ca = x509.load_pem_x509_certificate((VECTORS / "pki" / "TEST-ONLY-state-a-ca.cert.pem").read_bytes())
    key = serialization.load_pem_private_key((VECTORS / "pki" / "TEST-ONLY-state-a-ca.key.pem").read_bytes(), None)
    when = datetime.fromtimestamp(NOW_OF_WORLD - 3600, timezone.utc)
    entry = (
        x509.RevokedCertificateBuilder()
        .serial_number(serial)
        .revocation_date(when)
        .add_extension(x509.CRLReason(x509.ReasonFlags.key_compromise), critical=False)
        .build()
    )
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca.subject)
        .last_update(when)
        .next_update(datetime.fromtimestamp(NOW_OF_WORLD + 90 * 86400, timezone.utc))
        .add_extension(x509.CRLNumber(number), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), critical=False)
        .add_revoked_certificate(entry)
        .sign(key, hashes.SHA256())
    )
    return crl.public_bytes(serialization.Encoding.DER)


NOW_OF_WORLD = 1793628000


def test_signer_expired_and_revoked_is_signer_revoked() -> None:
    """README, the reasons of a list outcome: a signer that fails in several ways gets the first of signer-revoked,
    crl-stale, signer-expired and signer. The copy is signed with the key of a certificate that has run out
    (authority-a-expired) and that a newer CRL of its CA also revokes: the revocation is named, not the expiry."""
    holdings = holdings_of("suites/list/TV-LIST-015.json")
    name, fetched_at = "revocations-31-expired-key", 1793399000
    assert standing_of(holdings, name, fetched_at).reason == "signer-expired"  # as the world stands
    expired_cert = x509.load_pem_x509_certificate((VECTORS / "pki" / "TEST-ONLY-authority-a-expired.cert.pem").read_bytes())
    revoking = state_a_crl_revoking(expired_cert.serial_number, 500)
    standing = standing_of(replace(holdings, crls=(*holdings.crls, revoking)), name, None)
    assert {"dates", "revoked"} <= standing.signer.failures
    assert standing.reason == "signer-revoked"


def test_stale_crl_and_expired_signer_is_crl_stale() -> None:
    """The second place of the order: a CRL past its grace comes before an expired signer."""
    holdings = holdings_of("suites/list/TV-LIST-015.json")
    name, fetched_at = "revocations-31-expired-key", 1793399000
    late = replace(holdings, now=holdings.now + 3 * 86400)
    standing = standing_of(late, name, fetched_at)
    assert {"dates", "crl-stale"} <= standing.signer.failures and standing.reason == "crl-stale"


def test_maps() -> None:
    holdings = base()
    trust = Trust(holdings)
    found = trust.chain_map(AUTHORITY_A, None)
    assert found.version == "bm-1"
    assert found.sha256 == jose.sha256_b64url(holdings.boundary_maps["bm-1"])
    assert found.raw == holdings.boundary_maps["bm-1"]
    assert found.assignment["XAAA"] == "xa" and found.assignment["XBBA"] == "xb"
    assert trust.chain_map(AUTHORITY_A, "bm-0").version == "bm-0"
    assert trust.chain_map(AUTHORITY_A, "bm-9").version == "bm-1"
    # A version configured at another hash than the statement pins is not used for that pin (SB-0536).
    other = replace(holdings, boundary_maps={"bm-1": holdings.boundary_maps["bm-0"]})
    assert Trust(other).chain_map(AUTHORITY_A, None) is None


def older_pin_only() -> Holdings:
    """The base world, but the receiver configured the current version at another hash than the statement pins."""
    holdings = base()
    bm0 = holdings.boundary_maps["bm-0"]
    return replace(holdings, boundary_maps={"bm-1": bm0, "bm-0": bm0})


def authorization_judged(holdings: Holdings, asked: str | None) -> authz.Evaluation:
    """Authority A's credential C1 and Entity E's delegation D1, as gate 7 judges them for a request that names the
    version `asked`."""
    credential = json.loads((VECTORS / "fixtures/authorizations/C1.claims.json").read_text(encoding="utf-8"))
    delegation = json.loads((VECTORS / "fixtures/authorizations/D1.claims.json").read_text(encoding="utf-8"))
    raws = (
        jose.sign(credential, authz.TYP, *identity("authority-a")),
        jose.sign(delegation, authz.TYP, *identity("entity-e")),
    )
    _key, x5c = keys_of(CLIENT_V)
    return authz.evaluate(raws, CLIENT_V, x5c, Trust(holdings), {}, holdings.now, asked)


def test_a_chain_is_not_read_in_an_older_pin() -> None:
    for asked in (None, "bm-9"):
        evaluation = authorization_judged(older_pin_only(), asked)
        assert evaluation.links[0].reason == "boundary-map-unknown" and evaluation.chains == ()
    assert authorization_judged(older_pin_only(), "bm-9").links[1].reason is not None


def test_a_chain_is_read_in_the_requests_version_when_the_statement_pins_it() -> None:
    holdings = older_pin_only()
    evaluation = authorization_judged(holdings, "bm-0")
    assert [link.reason for link in evaluation.links] == [None, None] and len(evaluation.chains) == 1
    assert areas.chain_area(Trust(holdings), evaluation.chains[0], "bm-0").version == "bm-0"


def test_an_identification_query_reads_the_current_version_only() -> None:
    holdings = older_pin_only()
    chain = authorization_judged(holdings, "bm-0").chains[0]
    assert areas.chain_area(Trust(holdings), chain, None, areas.IDENTIFICATION).version is None
    assert areas.chain_area(Trust(base()), chain, None, areas.IDENTIFICATION).version == "bm-1"


def test_offer_map() -> None:
    holdings = base()
    file = holdings.boundary_maps["bm-1"]
    address = "https://maps.example.test/boundary-maps/bm-1.json"
    used = Trust(holdings).offer_map(address, file)
    assert (used.outcome, used.reason, used.held.version) == ("used", None, "bm-1")
    assert used.held.sha256 == jose.sha256_b64url(file)
    assert Trust(holdings).offer_map("http://maps.example.test/bm-1.json", file).reason == "address"
    assert Trust(holdings).offer_map(address, file + b"\n").reason == "hash"
    without = replace(holdings, boundary_maps={"bm-0": holdings.boundary_maps["bm-0"]})
    refused = Trust(without).offer_map(address, file)
    assert (refused.outcome, refused.reason, refused.held) == ("absent", "hash", None)


def offered_map(vector: str):
    """What Trust makes of the file a boundary-map vector brings, in the context that vector gives."""
    given = json.loads((VECTORS / vector).read_text(encoding="utf-8"))["input"]
    return Trust(holdings_of(vector)).offer_map(given["fetched_from"], given["body"].encode("utf-8"))


def test_map_that_fails_its_schema_is_not_used_and_alerts() -> None:
    """SB-0526: a file that matches its pin and is not valid against the boundary-map schema (a region with no
    `state`) is not used, reason `schema`, and the receiver alerts its team."""
    offered = offered_map("suites/list/TV-LIST-056.json")
    assert (offered.outcome, offered.reason, offered.held) == ("absent", "schema", None)
    assert offered.alert == {"code": "not-a-boundary-map", "version": "bm-8"}
    trust = Trust(holdings_of("suites/list/TV-LIST-056.json"))
    assert trust.file("bm-8") is None  # nothing was taken
    ordinary = Trust(base()).offer_map("https://maps.example.test/boundary-maps/bm-1.json", base().boundary_maps["bm-1"])
    assert ordinary.alert is None  # a good file raises none


def test_map_with_a_crossing_shape_is_used_and_alerts() -> None:
    """SB-5506: a shape with crossing edges raises an alert naming the region, and the file is used all the same."""
    vector = "suites/list/TV-LIST-055.json"
    given = json.loads((VECTORS / vector).read_text(encoding="utf-8"))["input"]
    trust = Trust(holdings_of(vector))
    offered = trust.offer_map(given["fetched_from"], given["body"].encode("utf-8"))
    assert (offered.outcome, offered.reason, offered.held.version) == ("used", None, "bm-9")
    assert offered.alert == {"code": "shape-invalid", "version": "bm-9", "regions": ["XAAA"]}
    assert trust.file("bm-9") is offered.held  # used: held as the file of that version


@pytest.mark.parametrize(
    ("address", "ok"),
    [
        ("https://state-a.example.test/clients.jws", True),
        ("https://state-a.example.test:443/clients.jws", True),
        ("https://state-a.example.test", True),
        ("http://state-a.example.test/clients.jws", False),
        ("https://state-a.example.test:8443/clients.jws", False),
        ("https://192.0.2.7/clients.jws", False),
        ("https://[2001:db8::7]/clients.jws", False),
        ("https://user@state-a.example.test/clients.jws", False),
        ("https://state-a..example.test/clients.jws", False),
        ("https:///clients.jws", False),
        ("ftp://state-a.example.test/clients.jws", False),
        ("state-a.example.test/clients.jws", False),
        (None, False),
    ],
)
def test_address_rule(address: object, ok: bool) -> None:
    assert address_ok(address) is ok


def test_read_map_and_region_code() -> None:
    file = base().boundary_maps["bm-1"]
    assert read_map(file).version == "bm-1"
    value = json.loads(file)
    value["regions"].append(value["regions"][0])
    for wrong in (b"not json", b"{}", json.dumps(value).encode()):
        with pytest.raises(ValueError):
            read_map(wrong)
    assert payloads.region_code("XAAA") == "XAAA"
    for wrong in ("xaaa", "XAAAA", 7, None, {"region": "XAAA"}):
        with pytest.raises(payloads.PayloadError):
            payloads.region_code(wrong)


def expired_statement() -> str:
    """Authority A's statement signed again, seq 8, whose own expiry is long past the test world's time."""
    claims = fixture_claims("fixtures/lists/state-a-statement-7.claims.json")
    claims["seq"] = 8
    claims["exp"] = base().now - 10 * params.CLOCK_WINDOW_S
    return jose.sign(claims, LIST_TYP, *keys_of(AUTHORITY_A))


def test_a_list_falls_with_its_statement() -> None:
    holdings = base()
    assert Trust(holdings).listings(CLIENT_V) and Trust(holdings).clients()
    in_date = fixture_claims("fixtures/lists/state-a-statement-7.claims.json")
    in_date["seq"] = 8
    in_date["exp"] = holdings.now + 86400
    held = [HeldFile(jose.sign(in_date, LIST_TYP, *keys_of(AUTHORITY_A)), holdings.now)]
    kept = Trust(holdings, held)
    assert kept.statement(AUTHORITY_A) is not None and kept.client_list(AUTHORITY_A).seq == 12
    assert any(listing.authority == AUTHORITY_A for listing in kept.listings(CLIENT_V))
    fallen = Trust(holdings, [HeldFile(expired_statement(), holdings.now)])
    assert fallen.held(AUTHORITY_A, "data-clients") is not None
    assert fallen._standing(fallen.held(AUTHORITY_A, "data-clients"), None, None).counts  # counts on its own
    assert fallen.statement(AUTHORITY_A) is None
    assert fallen.client_list(AUTHORITY_A) is None
    assert not any(listing.authority == AUTHORITY_A for listing in fallen.listings(CLIENT_V))
    assert fallen.entity_entry(AUTHORITY_A, ENTITY_E) is None
    assert fallen.entity_cas(AUTHORITY_A, ENTITY_E) == ()


def test_same_claims_signed_again_raise_no_alert() -> None:
    """SB-0538: two copies at one `seq` differ when their claims differ, not when the same claims are signed again;
    the copy held is kept either way."""
    trust = Trust(base())
    held = trust.held(AUTHORITY_A, "data-clients")
    again = jose.sign(dict(held.claims), LIST_TYP, *keys_of(AUTHORITY_A))
    assert again != held.raw and jose.parse(again).claims == jose.parse(held.raw).claims
    same = trust.offer(CLIENTS_ADDRESS, AUTHORITY_A, "data-clients", again)
    assert (same.outcome, same.reason, same.alert) == ("kept", "sequence", None)
    changed = dict(held.claims, next_update=held.claims["next_update"] + 1)
    other = trust.offer(CLIENTS_ADDRESS, AUTHORITY_A, "data-clients", jose.sign(changed, LIST_TYP, *keys_of(AUTHORITY_A)))
    assert (other.outcome, other.reason) == ("kept", "sequence")
    assert other.alert == {"code": "seq-conflict", "issuer": AUTHORITY_A, "list": "data-clients", "seq": held.seq}
    assert trust.held(AUTHORITY_A, "data-clients") is held


def test_a_list_fetched_while_its_statement_does_not_count_is_held() -> None:
    """SB-0522, SB-0528: a list fetched while its authority's statement does not count is not discarded for that: it
    is held, and counts once a statement does."""
    holdings = base()
    fallen = Trust(holdings, [HeldFile(expired_statement(), holdings.now)])
    assert fallen.statement(AUTHORITY_A) is None
    newer = fixture_text("fixtures/lists/authority-a-clients-13.jws")
    offered = fallen.offer(CLIENTS_ADDRESS, AUTHORITY_A, "data-clients", newer)
    assert (offered.outcome, offered.reason, offered.held.seq) == ("used", None, 13)
    assert fallen.held(AUTHORITY_A, "data-clients").seq == 13
    assert fallen.client_list(AUTHORITY_A) is None  # as if never fetched, while no statement counts
    in_date = fixture_claims("fixtures/lists/state-a-statement-7.claims.json")
    in_date["seq"] = 9
    in_date["exp"] = holdings.now + 86400
    statement = jose.sign(in_date, LIST_TYP, *keys_of(AUTHORITY_A))
    assert fallen.offer("https://state-a.example.test/statement.jws", AUTHORITY_A, "authority-statement", statement).outcome == "used"
    assert fallen.client_list(AUTHORITY_A).seq == 13  # counts now, unchanged


def test_iat_of_a_list_is_not_tested() -> None:
    """SB-0153: the `iat` of a list is not tested: a copy issued far in the future or in the past is taken."""
    holdings = base()
    for issued in (holdings.now + 10**6, 1):
        trust = Trust(holdings)
        claims = dict(trust.held(AUTHORITY_A, "data-clients").claims, seq=13, iat=issued)
        offered = trust.offer(CLIENTS_ADDRESS, AUTHORITY_A, "data-clients", jose.sign(claims, LIST_TYP, *keys_of(AUTHORITY_A)))
        assert (offered.outcome, offered.reason) == ("used", None), issued


def test_a_revocation_list_falls_with_its_statement() -> None:
    holdings = base()
    assert Trust(holdings).authority_revocations(AUTHORITY_A).seq == 31
    fallen = Trust(holdings, [HeldFile(expired_statement(), holdings.now)])
    assert fallen.held(AUTHORITY_A, "revocations") is not None
    assert fallen._standing(fallen.held(AUTHORITY_A, "revocations"), None, None).counts
    assert fallen.authority_revocations(AUTHORITY_A) is None


STATE_A_CA_SERIAL = 2  # the certificate of the State A CA in the kit, issued by the root
CA_REVOKED_AT = REVOCATION_TIME + 3600


def under_a_revoked_ca(holdings: Holdings, reason: x509.ReasonFlags | None) -> Holdings:
    """The world given, its root also publishing a CRL that revokes the State A CA, at a time after the test's copies."""
    return replace(holdings, crls=(*holdings.crls, root_crl_revoking_the_state_a_ca(reason, CA_REVOKED_AT, holdings.now + 30 * 86400)))


def revocations_standing(holdings: Holdings, raw: str, fetched_at: int):
    """The standing of a copy of Authority A's revocation list held since the time given."""
    trust = Trust(holdings, [HeldFile(raw, fetched_at)])
    assert trust.held(AUTHORITY_A, "revocations").raw == raw
    return trust.standing(trust.held(AUTHORITY_A, "revocations"))


def test_held_list_survives_a_ca_revoked_as_superseded() -> None:
    raw = fixture_text("fixtures/lists/authority-a-revocations-31.jws")
    world = under_a_revoked_ca(base(), x509.ReasonFlags.superseded)
    standing = revocations_standing(world, raw, CA_REVOKED_AT - 1)
    assert standing.counts and standing.reason is None
    assert [entry.serial for entry in standing.signer.revocations] == [STATE_A_CA_SERIAL]
    late = revocations_standing(world, raw, CA_REVOKED_AT)
    assert not late.counts and late.reason == "signer-revoked"


def test_held_list_falls_with_a_ca_revoked_for_compromise() -> None:
    raw = fixture_text("fixtures/lists/authority-a-revocations-31.jws")
    world = under_a_revoked_ca(base(), x509.ReasonFlags.ca_compromise)
    standing = revocations_standing(world, raw, CA_REVOKED_AT - 1)
    assert not standing.counts and standing.reason == "signer-revoked"


def test_held_list_falls_when_one_of_two_revocations_is_a_compromise() -> None:
    raw = derived("revocations-31-superseded-key")
    assert revocations_standing(revoked_world(), raw, REVOCATION_TIME - 1).counts  # the signer alone: kept
    world = under_a_revoked_ca(revoked_world(), x509.ReasonFlags.ca_compromise)
    standing = revocations_standing(world, raw, REVOCATION_TIME - 1)
    assert not standing.counts and standing.reason == "signer-revoked"
    assert len(standing.signer.revocations) == 2
