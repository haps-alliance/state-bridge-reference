"""Section 3: the order of an authorization's checks (SB-0340), and small chains (SB-0348 to SB-0351)."""

from dataclasses import replace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from conftest import VECTORS, base_vector, fixture_claims, fixture_text, identity, keys_of, root_crl_revoking_the_state_a_ca

from sbref import authz, jose
from sbref.conformance.context import load_holdings
from sbref.state import HeldFile
from sbref.trust import Trust

AUTHORITY, ENTITY, CLIENT = "urn:sb:test:authority-a", "urn:sb:test:entity-e", "urn:sb:test:client-v"
OTHER_CLIENT = "urn:sb:test:client-w"
BAND_IN_ANOTHER_REFERENCE = {
    "lower": {"value": 1, "reference": "geometric", "units": "M"},
    "upper": {"value": 2, "reference": "barometric", "units": "M"},
}


@pytest.fixture(scope="module")
def holdings():
    vector = base_vector()
    return load_holdings(vector, VECTORS)


def credential(signer: str = "authority-a", **changes: object) -> str:
    claims = {**fixture_claims("fixtures/authorizations/C1.claims.json"), **changes}
    return jose.sign({k: v for k, v in claims.items() if v is not None}, authz.TYP, *identity(signer))


def delegation(**changes: object) -> str:
    claims = {**fixture_claims("fixtures/authorizations/D1.claims.json"), **changes}
    return jose.sign({k: v for k, v in claims.items() if v is not None}, authz.TYP, *identity("entity-e"))


def badly_signed(raw: str) -> str:
    """The same header and claims under the signature of another object."""
    other = credential(use="another object")
    return raw.rsplit(".", 1)[0] + "." + other.rsplit(".", 1)[1]


def judge(holdings, *raws: str, issuer: str = CLIENT) -> authz.Evaluation:
    _key, x5c = keys_of(issuer)
    return authz.evaluate(raws, issuer, x5c, Trust(holdings), {}, holdings.now)


def reason(holdings, raw: str) -> str | None:
    return judge(holdings, raw).links[0].reason


def without_lists(holdings, *words: str):
    def label(raw: str) -> str:
        claims = jose.parse(raw).claims
        return claims["iss"] + claims["list"]

    return replace(holdings, lists=tuple(held for held in holdings.lists if label(held.raw) not in words))


def test_a_credential_and_its_delegation_form_a_chain(holdings) -> None:
    found = judge(holdings, credential(), delegation())
    assert [link.reason for link in found.links] == [None, None]
    assert len(found.chains) == 1 and found.chains[0].delegation is not None
    assert found.chains[0].authority == AUTHORITY and found.chains[0].state == "xa"
    assert found.chains[0].scopes == frozenset({"positions"})
    assert {copy.issuer for copy in found.relied.revocation_lists} == {AUTHORITY, ENTITY}


# SB-0340: one test for each adjacent pair of the order; the authorization fails both checks, the earlier one wins.


def test_iat_of_an_authorization_is_not_tested(holdings) -> None:
    """SB-0153: the `iat` of an authorization is not tested: one issued far in the future or in the past counts, as
    one issued now does; its `nbf` and `exp` are tested."""
    for issued in (holdings.now + 10**6, 1):
        found = judge(holdings, credential(iat=issued), delegation(iat=issued))
        assert [link.reason for link in found.links] == [None, None] and len(found.chains) == 1, issued
    assert reason(holdings, credential(iat=1, nbf=holdings.now + 10**6)) == "not-yet-valid"


def test_sb_ver_before_unknown_claim(holdings) -> None:
    assert reason(holdings, credential(sb_ver="0.0", colour="blue")) == "malformed"


def test_unknown_claim_before_purpose(holdings) -> None:
    link = judge(holdings, credential(colour="blue", purpose="other")).links[0]
    assert (link.reason, dict(link.detail)) == ("unknown-claim", {"claim": "colour", "sb_ver": {"core": "0.0"}})


def test_unknown_claim_in_airspace_is_named(holdings) -> None:
    link = judge(holdings, credential(airspace={"regions": ["XAAA"], "boundary_map": "bm-1"})).links[0]
    assert (link.reason, link.detail["claim"]) == ("unknown-claim", "airspace.boundary_map")


def _polygon(*corners: tuple[float, float]) -> dict:
    return {"vertices": [{"lat": lat, "lng": lng} for lat, lng in corners]}


def test_authorization_with_crossing_polygon_is_malformed(holdings) -> None:
    """SB-0341, SB-0662: a polygon with crossing edges, a repeated vertex or a last vertex equal to its first makes
    the authorization malformed, among the rest of its claims: after its unknown claims and its purpose."""
    square = ((0.0, 0.0), (0.0, 2.0), (2.0, 2.0), (2.0, 0.0))
    shapes = {
        "crossing": _polygon((0.0, 0.0), (2.0, 2.0), (0.0, 2.0), (2.0, 0.0)),
        "repeated": _polygon(square[0], square[1], square[1], square[2], square[3]),
        "closed": _polygon(*square, square[0]),
    }
    for shape in shapes.values():
        asked = credential(airspace={"polygons": [shape]})
        assert reason(holdings, asked) == "malformed"
        assert reason(holdings, credential(airspace={"regions": ["XAAA"], "polygons": [_polygon(*square), shape]})) == "malformed"
    good = credential(airspace={"polygons": [_polygon(*square)]})
    assert reason(holdings, good) != "malformed"  # a good polygon is one (this credential is not for the client)
    # Among the rest of its claims, after the unknown claims and the purpose (SB-0340):
    bowtie = credential(airspace={"polygons": [shapes["crossing"]]}, colour="blue")
    assert reason(holdings, bowtie) == "unknown-claim"
    assert reason(holdings, credential(airspace={"polygons": [shapes["crossing"]]}, purpose="other")) == "wrong-purpose"


def test_purpose_before_the_rest_of_the_schema(holdings) -> None:
    assert reason(holdings, credential(purpose="other", scopes=None)) == "wrong-purpose"
    assert reason(holdings, credential(purpose=None, scopes=None)) == "wrong-purpose"


def test_schema_before_issuer(holdings) -> None:
    assert reason(holdings, credential(iss="urn:sb:test:authority-z", scopes=None)) == "malformed"


def test_issuer_before_certificate(holdings) -> None:
    assert reason(holdings, credential("authority-a-revoked", iss="urn:sb:test:authority-z")) == "issuer-not-trusted"


def test_certificate_before_signature(holdings) -> None:
    newer = x509.load_pem_x509_crl((VECTORS / "pki" / "TEST-ONLY-state-a-ca-119.crl.pem").read_bytes())
    revoking = replace(holdings, crls=(*holdings.crls, newer.public_bytes(serialization.Encoding.DER)))
    assert reason(revoking, credential("authority-a-revoked")) == "revoked"
    assert reason(revoking, badly_signed(credential("authority-a-revoked"))) == "revoked"
    assert reason(revoking, badly_signed(credential())) == "signature-invalid"


def test_signature_before_dates(holdings) -> None:
    assert reason(holdings, badly_signed(credential(exp=holdings.now - 31))) == "signature-invalid"


def test_dates_before_signer_validity(holdings) -> None:
    long_ago = 1700000000  # before the signing certificate, and long expired
    assert reason(holdings, credential(nbf=long_ago, exp=long_ago + 10)) == "expired"
    assert reason(holdings, credential(nbf=long_ago)) == "outlives-signer"


def test_dates_have_leeway(holdings) -> None:
    assert reason(holdings, credential(nbf=holdings.now + 31)) == "not-yet-valid"
    assert reason(holdings, credential(exp=holdings.now - 31)) == "expired"
    assert reason(holdings, credential(nbf=holdings.now + 30, exp=holdings.now + 600)) != "not-yet-valid"
    assert reason(holdings, credential(nbf=holdings.now - 600, exp=holdings.now - 30)) != "expired"


def test_signer_validity_before_map_pin(holdings) -> None:
    unpinned = replace(holdings, boundary_maps={})
    assert reason(unpinned, credential(nbf=1700000000)) == "outlives-signer"
    assert reason(unpinned, credential()) == "boundary-map-unknown"


def test_map_pin_before_limits(holdings) -> None:
    unpinned = replace(holdings, boundary_maps={})
    assert reason(unpinned, credential(vertical=BAND_IN_ANOTHER_REFERENCE)) == "boundary-map-unknown"


def test_limits_before_withdrawal(holdings) -> None:
    bare = without_lists(holdings, AUTHORITY + "revocations")
    assert reason(bare, credential(vertical=BAND_IN_ANOTHER_REFERENCE)) == "limit-not-evaluable"
    assert reason(bare, credential()) == "no-revocation-list"


def test_withdrawal_before_chain(holdings) -> None:
    bare = without_lists(holdings, AUTHORITY + "revocations")
    assert reason(bare, credential(sub="urn:sb:test:entity-z")) == "no-revocation-list"
    assert reason(holdings, credential(sub="urn:sb:test:entity-z")) == "wrong-subject"


def test_parent_before_subject(holdings) -> None:
    assert reason(holdings, delegation(sub=OTHER_CLIENT)) == "no-valid-parent"


def test_chain_before_listing(holdings) -> None:
    unlisted = "urn:sb:test:client-u"
    found = judge(holdings, credential(), delegation(), issuer=unlisted)
    assert [link.reason for link in found.links] == ["wrong-subject", "wrong-subject"]
    found = judge(holdings, credential(), delegation(sub=unlisted), issuer=unlisted)
    assert [link.reason for link in found.links] == ["client-not-listed", "client-not-listed"]


# SB-0348 to SB-0351, on small chains.


def test_sb_0348_a_delegation_derives_by_issuer_and_series(holdings) -> None:
    other_series = "11111111-1111-4111-8111-111111111111"
    found = judge(holdings, credential(), delegation(parent=other_series))
    assert [link.reason for link in found.links] == ["wrong-subject", "no-valid-parent"]
    found = judge(holdings, credential(sub="urn:sb:test:entity-z"), delegation())
    assert [link.reason for link in found.links] == ["wrong-subject", "no-valid-parent"]


def test_sb_0349_a_delegation_needs_a_valid_credential(holdings) -> None:
    assert reason(holdings, delegation()) == "no-valid-parent"
    found = judge(holdings, credential(exp=holdings.now - 31), delegation())
    assert [link.reason for link in found.links] == ["expired", "no-valid-parent"]


def test_sb_0350_not_delegable(holdings) -> None:
    found = judge(holdings, credential(delegable=False), delegation())
    assert [link.reason for link in found.links] == ["wrong-subject", "not-delegable"]
    other = credential(delegable=True, jti="22222222-2222-4222-8222-222222222222")
    found = judge(holdings, credential(delegable=False), other, delegation())
    assert [link.reason for link in found.links] == ["wrong-subject", None, None]


def test_sb_0351_wrong_subject(holdings) -> None:
    assert reason(holdings, credential()) == "wrong-subject"
    found = judge(holdings, credential(), delegation(sub=OTHER_CLIENT))
    assert [link.reason for link in found.links] == ["wrong-subject", "wrong-subject"]
    second = delegation(sub=OTHER_CLIENT, jti="33333333-3333-4333-8333-333333333333")
    found = judge(holdings, credential(), delegation(), second)
    assert [link.reason for link in found.links] == [None, None, "wrong-subject"]


def test_an_authorization_that_cannot_be_read(holdings) -> None:
    link = judge(holdings, "not-a-jws").links[0]
    assert (link.reason, link.jti, link.claims) == ("malformed", None, None)


def test_authorization_survives_a_ca_revoked_as_superseded(holdings) -> None:
    revoked_at = holdings.now - 3600
    world = replace(
        holdings,
        crls=(*holdings.crls, root_crl_revoking_the_state_a_ca(x509.ReasonFlags.superseded, revoked_at, holdings.now + 86400)),
    )
    raws = (credential(), delegation())
    _key, x5c = keys_of(CLIENT)
    # The lists the credential's check reads were fetched before the CA was revoked.
    fetched_before = [
        HeldFile(fixture_text(f"fixtures/lists/{name}.jws"), revoked_at - 1)
        for name in ("state-a-statement-7", "authority-a-clients-12", "authority-a-revocations-31", "entity-e-revocations-4")
    ]

    def reasons(first_verified: dict[str, int]) -> list[str | None]:
        found = authz.evaluate(raws, CLIENT, x5c, Trust(world, fetched_before), first_verified, world.now)
        return [link.reason for link in found.links]

    digests = [jose.sha256_b64url(raw.encode("utf-8")) for raw in raws]
    # The client's own certificate sits under the same CA and is judged now, so the chain ends at its listing;
    # what is tested is that the signature stage no longer reads "revoked".
    assert "revoked" not in reasons({digest: revoked_at - 1 for digest in digests})
    assert reasons({digest: revoked_at for digest in digests})[0] == "revoked"
    assert reasons({})[0] == "revoked"
