"""Holdings built from real vectors."""

import json

import pytest
from conftest import VECTORS
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from sbref import jose
from sbref.conformance.context import load_holdings, own_key


def _vector(relative: str) -> dict:
    return json.loads((VECTORS / relative).read_text(encoding="utf-8"))


def test_holdings_of_a_real_vector() -> None:
    h = load_holdings(_vector("suites/aq/TV-AQ-001.json"), VECTORS)
    assert h.now == 1793628000
    assert len(h.trust_anchors) == 1
    x509.load_der_x509_certificate(h.trust_anchors[0])
    assert [s.code for s in h.states] == ["xa", "xb"]
    for state in h.states:
        for statement in state.statements:
            jose.parse(statement)
    assert len(h.lists) == 5
    assert len(h.crls) == 4
    for crl in h.crls:
        x509.load_der_x509_crl(crl)
    assert jose.sha256_b64url(h.boundary_maps["bm-1"]) == "XRHaQ77yTgdW3TfbUxYldBItFqZcSeP4soB-GuK9M-I"
    assert h.profile.message_signing_eku == "1.3.6.1.4.1.11243.20.1.1"
    assert len(h.profile.levels) == 3 and h.profile.levels[0][0] == "LowDevice"
    assert h.extra["ois"] == "urn:sb:test:ois-x"
    typed = {"time", "trust_anchors", "states", "lists", "crls", "boundary_maps", "supported_versions"}
    assert not typed & set(h.extra)
    assert h.supported_versions == ({"core": "0.0"},)


def test_every_context_loads() -> None:
    entries = json.loads((VECTORS / "manifest.json").read_text(encoding="utf-8"))["vectors"]
    assert len(entries) == 667
    for entry in entries:
        load_holdings(_vector(entry["file"]), VECTORS)


def test_missing_path_names_the_vector() -> None:
    vector = _vector("suites/aq/TV-AQ-001.json")
    vector["context"]["lists"] = ["fixtures/lists/nope.jws"]
    with pytest.raises(FileNotFoundError, match="TV-AQ-001"):
        load_holdings(vector, VECTORS)


def _identity(name: str) -> dict:
    index = json.loads((VECTORS / "pki" / "pki.json").read_text(encoding="utf-8"))
    return next(i for i in index["identities"] if i["name"] == name)


@pytest.mark.parametrize(("participant", "name"), [("urn:sb:test:ois-x", "ois-x"), ("urn:sb:test:client-v", "client-v"),
                                                   ("urn:sb:xa:ois-x", "ois-x-xa")])
def test_own_key(participant: str, name: str) -> None:
    key, x5c = own_key(participant, VECTORS)
    cert = x509.load_der_x509_certificate(x5c[0])
    spki = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    assert key.public_key().public_bytes(*spki) == cert.public_key().public_bytes(*spki)
    pem = (VECTORS / "pki" / _identity(name)["cert_file"]).read_bytes()
    assert x509.load_pem_x509_certificate(pem).public_bytes(serialization.Encoding.DER) == x5c[0]
    assert len(x5c) == 2


def test_own_key_unknown() -> None:
    with pytest.raises(KeyError):
        own_key("urn:sb:test:nobody", VECTORS)


def test_own_key_skips_variants(tmp_path) -> None:
    import shutil

    shutil.copytree(VECTORS / "pki", tmp_path / "pki")
    index_path = tmp_path / "pki" / "pki.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    names = [i["name"] for i in index["identities"]]
    first, variant = names.index("client-v"), names.index("client-v-expired")
    ids = index["identities"]
    ids[first], ids[variant] = ids[variant], ids[first]
    index_path.write_text(json.dumps(index), encoding="utf-8")
    _, x5c = own_key("urn:sb:test:client-v", tmp_path)
    pem = (VECTORS / "pki" / _identity("client-v")["cert_file"]).read_bytes()
    assert x509.load_pem_x509_certificate(pem).public_bytes(serialization.Encoding.DER) == x5c[0]


def _fleet_file(tmp_path, flights: list[dict]):
    """A fleet file under tmp_path, and a vector's context that names it."""
    fleet = {"operators": [{"id": "urn:sb:test:operator-a", "complete": True}], "flights": flights, "cooperative_zones": []}
    (tmp_path / "fleet.json").write_text(json.dumps(fleet), encoding="utf-8")
    return {"id": "TV-X-000", "context": {"fleet": "fleet.json"}}


def _base_flight(name: str) -> dict:
    return json.loads((VECTORS / "fixtures" / "fleets" / "base.json").read_text(encoding="utf-8"))["flights"][name]


def test_fleet_flight_without_position(tmp_path) -> None:
    """README, the fleet file: a flight with no `position` is one the OIS knows only through a cooperative zone."""
    from sbref.conformance.kinds.area_query import _fleet

    bare = {key: value for key, value in _base_flight(1).items() if key != "position"}
    fleet = _fleet(_fleet_file(tmp_path, [_base_flight(0), bare]), tmp_path)
    assert [held.flight for held in fleet.positions] == [_base_flight(0)["flight_id"]]
    assert set(fleet.identifications) == {_base_flight(0)["flight_id"], bare["flight_id"]}


def test_fleet_identification_is_the_files(tmp_path) -> None:
    """README, the fleet file: the identification a flight holds is the file's, as it stands; none is made up."""
    from sbref.conformance.kinds.area_query import _fleet

    own = {"schema_version": "0.4",
           "operator": {"operator_id": "urn:sb:test:operator-a", "name": "Named In The File", "state_of_operator": "XA",
                        "contacts": [{"role": "operations_24x7", "email": "file@operator-a.example.test"}]}}
    flights = [{**_base_flight(0), "identification": own}, {k: v for k, v in _base_flight(1).items() if k != "identification"}]
    fleet = _fleet(_fleet_file(tmp_path, flights), tmp_path)
    assert dict(fleet.identifications[flights[0]["flight_id"]].payload) == own
    assert flights[1]["flight_id"] not in fleet.identifications


def test_receipt_times_reach_the_state() -> None:
    """README, `receipt_times`: the `iat` of each client's latest receipt, for the OIS's state."""
    from sbref.conformance.kinds.area_query import _state

    vector = _vector("suites/aq/TV-AQ-178.json")
    state = _state(vector, load_holdings(vector, VECTORS), VECTORS)
    assert state.receipt_times == {"urn:sb:test:client-v": 1793624400}
