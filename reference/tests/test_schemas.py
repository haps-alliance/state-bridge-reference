"""The schema loader: every file loads, every reference resolves, the typ table is section 1's."""

import json
import re

from conftest import REPO, fixture_text

from sbref import jose, schemas


def test_every_schema_loads_and_resolves() -> None:
    files = sorted(schemas.schema_dir().rglob("*.json"))
    assert len(files) > 30
    for path in files:
        name = path.relative_to(schemas.schema_dir()).as_posix()
        schemas.validator(name)
        schemas.errors(name, {})  # raises on an unresolvable reference


def test_fixture_list_validates() -> None:
    claims = jose.parse(fixture_text("fixtures/lists/authority-a-clients-12.jws")).claims
    assert schemas.errors("lists/list.json", claims) == []
    without_iss = {k: v for k, v in claims.items() if k != "iss"}
    errs = schemas.errors("lists/list.json", without_iss)
    assert errs and any("iss" in e for e in errs)


def test_nested_reference_is_followed() -> None:
    claims = jose.parse(fixture_text("fixtures/lists/authority-a-clients-12.jws")).claims
    assert schemas.errors("lists/list.json", dict(claims, iss="not a participant id"))


def test_typ_table_matches_section_1() -> None:
    text = (REPO / "spec" / "01-architecture.md").read_text(encoding="utf-8")
    table = {}
    for m in re.finditer(r"^\| `(sb-[a-z-]+\+jwt)` \|.*\]\(schemas/([a-z/-]+\.json)\) \|$", text, re.M):
        table[m.group(1)] = m.group(2)
    assert len(table) == 12
    assert schemas.TYP_SCHEMA == table
    for name in table.values():
        assert (schemas.schema_dir() / name).is_file()
