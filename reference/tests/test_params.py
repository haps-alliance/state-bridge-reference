"""The parameters against the tables of section 14."""

import re

from conftest import REPO

from sbref import params


def _table() -> dict[str, tuple[int | float, str]]:
    """Every parameter row of spec/14-parameters.md: ID -> (number, unit)."""
    rows = {}
    for line in (REPO / "spec" / "14-parameters.md").read_text(encoding="utf-8").splitlines():
        if line.startswith("| P-"):
            cells = [c.strip() for c in line.strip("|").split("|")]
            text = cells[2].replace(",", "")
            rows[cells[0]] = (float(text) if "." in text else int(text), cells[3])
    return rows


def test_parameters_match_section_14() -> None:
    table = _table()
    assert len(table) > 40
    assert params.PARAMETERS == table
    assert set(params.PARAMETERS) == set(table)


def test_named_constants() -> None:
    assert params.QUERY_BODY_BYTES == 2_048_000
    assert params.CRL_GRACE_S == 86_400
    assert params.REPLAY_WINDOW_S == 65
    assert params.TOLERANCE_NM == 0.25
    assert params.SPEC_CORE == "0.0"
    assert params.SMALL_BODY_BYTES == 256_000
    assert params.LEASE_S == 86_400
