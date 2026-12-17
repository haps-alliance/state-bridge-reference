"""The ordered list of specification files. The edition and the traceability check read it from here."""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class SpecFile:
    path: str                    # relative to spec/
    number: int | None           # section number in the edition; None for the glossary
    block: str | None            # "06" for SB-06xx (and overflow SB-56xx); None if no requirements
    design: tuple[str, ...]      # design-rule selectors: "chN", "N.M–N.K", a leading "!" removes


OUTLINE: tuple[SpecFile, ...] = (
    SpecFile("00-introduction.md", 0, "00", ()),
    SpecFile("01-architecture.md", 1, "01", ("ch1", "6.6–6.23")),
    SpecFile("02-identity.md", 2, "02", ("ch2",)),
    SpecFile("03-authorization.md", 3, "03", ("ch3",)),
    SpecFile("04-compliance.md", 4, "04", ("ch4",)),
    SpecFile("05-lists-and-check-in.md", 5, "05", ("ch5",)),
    SpecFile("06-area-query.md", 6, "06", ("ch6", "!6.6–6.23")),
    SpecFile("07-identification-query.md", 7, "07", ("ch7",)),
    SpecFile("08-fan-out.md", 8, "08", ("ch8",)),
    SpecFile("09-errors.md", 9, "09", ("ch9",)),
    SpecFile("10-rotation-and-revocation.md", 10, "10", ("ch10",)),
    SpecFile("11-degraded-data.md", 11, "11", ("ch11",)),
    SpecFile("12-audit.md", 12, "12", ("ch12",)),
    SpecFile("13-versions.md", 13, "13", ("ch13",)),
    SpecFile("14-parameters.md", 14, None, ()),
    SpecFile("15-reserved.md", 15, "15", ("15.1–15.10",)),
    SpecFile("16-payloads.md", 16, "16", ()),
    SpecFile("glossary.md", None, None, ()),
)

_RULE = re.compile(r"^(\d+)\.(\d+)$")
_RANGE = re.compile(r"^(\d+)\.(\d+)–(\d+)\.(\d+)$")


def rule_key(rule: str) -> tuple[int, int]:
    """Sort key for a design rule "N.M"."""
    m = _RULE.match(rule)
    if not m:
        raise ValueError(f"not a design rule: {rule!r}")
    return int(m.group(1)), int(m.group(2))


def _select(selector: str, all_rules: set[str]) -> set[str]:
    if selector.startswith("ch"):
        n = int(selector[2:])
        return {r for r in all_rules if rule_key(r)[0] == n}
    m = _RANGE.match(selector)
    if m:
        c1, a, c2, b = (int(g) for g in m.groups())
        if c1 != c2:
            raise ValueError(f"range crosses chapters: {selector!r}")
        return {r for r in all_rules if rule_key(r)[0] == c1 and a <= rule_key(r)[1] <= b}
    if _RULE.match(selector):
        return {selector} & all_rules
    raise ValueError(f"bad design selector: {selector!r}")


def design_rules_for(spec_file: SpecFile, all_rules: set[str]) -> set[str]:
    """The design rules a specification file is responsible for."""
    result: set[str] = set()
    for selector in spec_file.design:
        if selector.startswith("!"):
            result -= _select(selector[1:], all_rules)
        else:
            result |= _select(selector, all_rules)
    return result


def expected_block_prefixes(block: str) -> tuple[str, str]:
    """The two-digit ID prefixes a block owns: its own and the overflow (block + 50)."""
    return block, f"{int(block) + 50:02d}"
