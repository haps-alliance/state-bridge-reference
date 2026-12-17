"""The schemas check: references, the OpenAPI file, the examples and the fixtures."""
from __future__ import annotations

import json

from conftest import REPO, check, edit, reasons
from protocol_helpers import VREL, WORLD, copy_tree
from sbtools import jws, pki as pkimod


def test_schemas_check_clean_on_the_repository():
    rc, out = check("schemas", REPO)
    assert rc == 0 and all(line.startswith("examples content: ") for line in out.splitlines()), out


def test_schemas_ref_unresolved(tmp_path):
    root = copy_tree(tmp_path / "repo")
    edit(root, "spec/schemas/messages/area-query.json", '"../common/uuid.json"', '"../common/no-such-file.json"')
    rc, out = check("schemas", root)
    assert rc == 1 and "ref-unresolved" in reasons(out), out
    assert "messages/area-query.json" in out


def test_schemas_ref_to_missing_pointer(tmp_path):
    root = copy_tree(tmp_path / "repo")
    edit(root, "spec/schemas/messages/area-query.json", "#/$defs/area_item", "#/$defs/no_such_def")
    rc, out = check("schemas", root)
    assert rc == 1 and "ref-unresolved" in reasons(out), out


def test_schemas_invalid_schema_and_openapi(tmp_path):
    root = copy_tree(tmp_path / "repo")
    edit(root, "spec/schemas/common/uuid.json", '"type": "string"', '"type": "strng"')
    edit(root, "spec/api/openapi.yaml", "x-sb-claims: '../schemas/messages/area-query.json'", "x-sb-claims: '../schemas/messages/nope.json'")
    rc, out = check("schemas", root)
    assert rc == 1 and "schema-invalid" in reasons(out), out
    root2 = copy_tree(tmp_path / "repo2")
    edit(root2, "spec/api/openapi.yaml", "x-sb-claims: '../schemas/messages/area-query.json'", "x-sb-claims: '../schemas/messages/nope.json'")
    rc, out = check("schemas", root2)
    assert rc == 1 and reasons(out) == {"openapi-invalid"}, out
    root3 = copy_tree(tmp_path / "repo3")
    edit(root3, "spec/api/openapi.yaml", "openapi: 3.1.0", "openapi: 9.9.9")
    rc, out = check("schemas", root3)
    assert rc == 1 and "openapi-invalid" in reasons(out), out


def test_examples_missing_and_invalid(tmp_path):
    root = copy_tree(tmp_path / "repo")
    (root / "spec/examples/sb-area-query/client-v-two-regions.jws").unlink()
    edit(root, "spec/examples/problem-details/clock-skew.json", '"status": 401', '"status": 400')
    rc, out = check("schemas", root)
    assert rc == 1 and reasons(out) == {"example-missing", "example-invalid"}, out


def test_examples_mismatch(tmp_path):
    root = copy_tree(tmp_path / "repo")
    edit(root, "spec/examples/sb-area-query/client-v-two-regions.claims.json", "State A en-route display", "State A en-route display 2")
    rc, out = check("schemas", root)
    assert rc == 1 and reasons(out) == {"example-mismatch"}, out


def test_examples_signature(tmp_path):
    root = copy_tree(tmp_path / "repo")
    # The same claims, signed by another participant's key and certificate: the signature verifies against
    # x5c[0] and the path is good, but the certificate does not name the issuer.
    built = pkimod.build(WORLD["pki"])
    path = root / "spec/examples/sb-area-query"
    claims = json.loads((path / "client-v-two-regions.claims.json").read_text())
    (path / "client-v-two-regions.jws").write_text(built.sign("client-w", "sb-area-query+jwt", claims) + "\n")
    rc, out = check("schemas", root)
    assert rc == 1 and reasons(out) == {"example-signature"}, out
    # A tampered signature is caught as well.
    good = built.sign("client-v", "sb-area-query+jwt", claims)
    (path / "client-v-two-regions.jws").write_text(good[:-4] + ("AAAA" if good[-4:] != "AAAA" else "BBBB") + "\n")
    rc, out = check("schemas", root)
    assert rc == 1 and reasons(out) == {"example-signature"}, out


def test_fixtures_invalid(tmp_path):
    root = copy_tree(tmp_path / "repo")
    edit(root, f"{VREL}/fixtures/authorizations/C1.claims.json", '"purpose": "state-bridge"', '"purpose": "other"')
    rc, out = check("schemas", root)
    assert rc == 1 and "fixture-invalid" in reasons(out), out
