"""The codes against the tables of section 9."""

from conftest import REPO

from sbref import codes


def test_codes_match_section_9() -> None:
    text = (REPO / "spec" / "09-errors.md").read_text(encoding="utf-8")
    lists = {
        "errors": (tuple(codes.ERROR_CODES), 13),
        "warnings": (codes.WARNINGS, 3),
        "sub-reasons": (codes.SUB_REASONS, 17),
        "drop reasons": (codes.DROP_REASONS, 2),
        "fault-report codes": (codes.FAULT_REPORT_CODES, 7),
    }
    for name, (items, count) in lists.items():
        assert len(items) == count == len(set(items)), name
        for code in items:
            assert f"`{code}`" in text, f"{name}: {code}"


def test_error_statuses_and_classes() -> None:
    for status, klass in codes.ERROR_CODES.values():
        assert klass in ("wait", "fix", "stop")
        assert 400 <= status <= 503
