"""The authority's signing functions, tested against the fixtures of the vectors and the receivers' refusals."""

import re

import pytest
from authority_support import AUTHORITY, client, signer_of, write_config
from conftest import VECTORS, fixture_claims

from sbref import jose, schemas
from sbref.authority import issue
from sbref.authority.config import ConfigError, load_signer, read_config

SERIES = "624a2267-1f91-4f13-9e3c-7522923a22ff"
JTI = "994d0bfd-40b3-445b-ba09-2547740d9535"
RETENTION = "https://state-a.example.test/rules/retention"


@pytest.fixture
def world(tmp_path):
    return signer_of(write_config(tmp_path))


def claims_of(raw: str) -> dict:
    return jose.parse(raw).claims


def test_statement_equals_the_fixture(world) -> None:
    config, signer = world
    raw = issue.statement(config, signer, 1793577600, 7)
    assert claims_of(raw) == fixture_claims("../examples/sb-list/authority-statement.claims.json")
    assert jose.parse(raw).header["typ"] == "sb-list+jwt" and jose.signature_ok(jose.parse(raw))


def test_client_list_equals_the_fixture(world) -> None:
    config, signer = world
    raw = issue.client_list(config, signer, 1793491200, 12)
    assert claims_of(raw) == fixture_claims("../examples/sb-list/data-client-list.claims.json")


def test_revocation_list_equals_the_fixture(world) -> None:
    config, signer = world
    raw = issue.revocation_list(config, signer, 1793626200, 32, None, [JTI], [])
    assert claims_of(raw) == fixture_claims("../examples/sb-list/revocation-list.claims.json")


def credential(world, **changes) -> str:
    config, signer = world
    given = {
        "sub": "urn:sb:test:entity-e", "jti": JTI, "series": SERIES, "regions": ["XAAA", "XAAB", "XAAC"],
        "polygons": [], "scopes": ["positions", "identification"], "exp": 1793923200, "delegable": True,
        "retention": RETENTION, "use": "air traffic services",
    }  # fmt: skip
    return issue.credential(config, signer, changes.pop("now", 1793318400), **{**given, **changes})


def test_credential_equals_the_fixture(world) -> None:
    raw = credential(world)
    assert claims_of(raw) == fixture_claims("../examples/sb-authorization/credential-c1.claims.json")
    assert jose.parse(raw).header["typ"] == "sb-authorization+jwt"


def test_every_signed_object_is_valid_against_its_schema(world) -> None:
    config, signer = world
    for raw, schema in (
        (issue.statement(config, signer, 1793577600, 1), "lists/list.json"),
        (issue.client_list(config, signer, 1793577600, 1), "lists/list.json"),
        (issue.revocation_list(config, signer, 1793577600, 1, None, [], []), "lists/list.json"),
        (credential(world), "messages/authorization.json"),
    ):
        assert schemas.errors(schema, claims_of(raw)) == []
        assert claims_of(raw)["iss"] == AUTHORITY


def test_sb_0311_validity_inside_the_certificate(world) -> None:
    _config, signer = world
    from cryptography import x509

    end = int(x509.load_der_x509_certificate(signer.x5c[0]).not_valid_after_utc.timestamp())
    assert credential(world, now=end - 1000, exp=end)  # as long as the certificate, not longer
    with pytest.raises(ValueError, match="SB-0311"):
        credential(world, now=end - 1000, exp=end + 1)
    start = int(x509.load_der_x509_certificate(signer.x5c[0]).not_valid_before_utc.timestamp())
    with pytest.raises(ValueError, match="SB-0311"):
        credential(world, now=start - 10, exp=start + 1000)


def test_sb_0322_region_of_another_state_refused(tmp_path) -> None:
    other = [{"region": "XBBA", "basis": "ats"}]
    config, signer = signer_of(write_config(tmp_path, regions=[{"region": "XAAA", "basis": "ats"}, *other]))
    with pytest.raises(ValueError, match="SB-0322.*XBBA"):
        issue.statement(config, signer, 1793577600, 1)
    path = write_config(tmp_path, clients=[client("client-v", ["XAAA", "XBBA"])])
    config, signer = signer_of(path)
    with pytest.raises(ValueError, match="SB-0503.*XBBA"):
        issue.client_list(config, signer, 1793577600, 1)


def test_sb_0322_a_region_not_on_the_map_is_refused_too(tmp_path) -> None:
    config, signer = signer_of(write_config(tmp_path, regions=[{"region": "XAZZ", "basis": "ats"}]))
    with pytest.raises(ValueError, match="SB-0322.*XAZZ"):
        issue.statement(config, signer, 1793577600, 1)


def test_sb_0322_the_basis_in_v0_is_ats(tmp_path) -> None:
    config, signer = signer_of(write_config(tmp_path, regions=[{"region": "XAAA", "basis": "sovereign"}]))
    with pytest.raises(ValueError, match="SB-0322.*sovereign"):
        issue.statement(config, signer, 1793577600, 1)


def test_a_credential_names_only_regions_of_the_statement(tmp_path) -> None:
    world = signer_of(write_config(tmp_path, regions=[{"region": "XAAA", "basis": "ats"}]))
    with pytest.raises(ValueError, match="SB-0322.*XAAB"):
        credential(world)
    with pytest.raises(ValueError, match="SB-0322.*XBBA"):
        credential(world, regions=["XBBA"])


def test_sb_0323_a_credential_stays_within_the_cap_of_its_region(tmp_path) -> None:
    world = signer_of(write_config(tmp_path, regions=[{"region": code, "basis": "ats", "cap": ["positions"]} for code in ("XAAA", "XAAB", "XAAC")]))
    config, signer = world
    assert claims_of(issue.statement(config, signer, 1793577600, 1))["regions"][0]["cap"] == ["positions"]
    with pytest.raises(ValueError, match="SB-0323"):
        credential(world)
    assert credential(world, scopes=["positions"])


def test_sb_0306_polygons_are_valid_and_without_crossing_edges(world) -> None:
    square = {"vertices": [{"lat": 0.0, "lng": 0.0}, {"lat": 0.0, "lng": 1.0}, {"lat": 1.0, "lng": 1.0}, {"lat": 1.0, "lng": 0.0}]}
    bow_tie = {"vertices": [{"lat": 0.0, "lng": 0.0}, {"lat": 1.0, "lng": 1.0}, {"lat": 0.0, "lng": 1.0}, {"lat": 1.0, "lng": 0.0}]}
    assert claims_of(credential(world, polygons=[square], regions=[]))["airspace"] == {"polygons": [square]}
    with pytest.raises(ValueError, match="SB-0306"):
        credential(world, polygons=[bow_tie], regions=[])


def test_sb_0300_a_credential_with_no_airspace_or_no_scope_is_not_signed(world) -> None:
    with pytest.raises(ValueError, match="SB-0300"):
        credential(world, regions=[])
    with pytest.raises(ValueError, match="SB-0300"):
        credential(world, scopes=[])
    with pytest.raises(ValueError, match="SB-0300"):
        credential(world, exp=1793318400)


def test_sb_0525_a_seq_not_above_the_last_is_refused(world) -> None:
    config, signer = world
    for make in (issue.statement, issue.client_list):
        with pytest.raises(ValueError, match="SB-0525"):
            make(config, signer, 1793577600, 7, 7)
        assert make(config, signer, 1793577600, 8, 7)
    with pytest.raises(ValueError, match="SB-0525"):
        issue.revocation_list(config, signer, 1793577600, 3, 5, [], [])


def test_sb_1014_a_withdrawn_series_is_not_reused(world) -> None:
    with pytest.raises(ValueError, match="SB-1014"):
        credential(world, withdrawn_series=[SERIES])
    assert credential(world, withdrawn_series=["another"])


def test_sb_0505_the_revocation_list_has_an_expiry_and_a_next_update(world) -> None:
    config, signer = world
    claims = claims_of(issue.revocation_list(config, signer, 1000, 1, None, [], []))
    assert (claims["next_update"], claims["exp"]) == (1000 + 86400, 1000 + 604800)


def test_sb_0518_an_expiry_on_the_statement_and_the_client_list_when_the_config_gives_one(tmp_path) -> None:
    config, signer = signer_of(write_config(tmp_path, statement_exp_s=1000, clients_exp_s=2000))
    assert claims_of(issue.statement(config, signer, 10, 1))["exp"] == 1010
    assert claims_of(issue.client_list(config, signer, 10, 1))["exp"] == 2010


def test_sb_0324_policy_levels_are_mapped_when_the_config_gives_them(tmp_path) -> None:
    given = [{"ca": "CN=TEST-ONLY State A Issuing CA,O=State A TEST,C=XA", "policy": "1.3.6.1.4.1.99999.1", "level": "MediumDevice"}]
    config, signer = signer_of(write_config(tmp_path, policy_levels=given, min_level="LowDevice"))
    assert claims_of(issue.statement(config, signer, 10, 1))["policy_levels"] == given
    assert claims_of(issue.client_list(config, signer, 10, 1))["min_level"] == "LowDevice"


def test_the_config_is_refused_with_a_plain_message(tmp_path) -> None:
    for change, words in (
        ({"state": None}, "state is missing"),
        ({"surprise": 1}, "surprise is not a field"),
        ({"ca": ["not a name"]}, "ca[0] is not an RFC 4514 name"),
        ({"boundary_maps": [{"version": "bm-1", "url": "https://m.example.test/bm-1.json", "sha256": "abc"}]}, "needs a file"),
        ({"statement_next_update_s": 0}, "statement_next_update_s must be a whole number"),
        ({"clients": [{"id": "urn:sb:test:client-v"}]}, "clients[0].serves is missing"),
    ):
        path = write_config(tmp_path, **change)
        with pytest.raises(ConfigError, match=re.escape(words)):
            read_config(path)


def test_the_key_must_be_the_key_of_the_certificate(tmp_path) -> None:
    other = VECTORS / "pki" / "TEST-ONLY-authority-b.key.pem"
    config = read_config(write_config(tmp_path, key_file=str(other)))
    with pytest.raises(ConfigError, match="not the key of the first certificate") as caught:
        load_signer(config, lambda: "x")
    assert "PRIVATE KEY" not in str(caught.value)


def test_the_config_with_a_file_and_a_wrong_sha256_is_refused(tmp_path) -> None:
    maps = [{"version": "bm-1", "url": "https://m.example.test/bm-1.json", "file": str(VECTORS / "fixtures/boundary-maps/bm-1.json"), "sha256": "wrong"}]
    with pytest.raises(ConfigError, match="not the file's"):
        read_config(write_config(tmp_path, boundary_maps=maps))
