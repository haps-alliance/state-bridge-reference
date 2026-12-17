"""Reading the frozen copy of the design input."""
from __future__ import annotations

import re
from pathlib import Path

_CHAPTER_FILE = re.compile(r"^(\d\d)-.*\.md$")
_ROUND_ID = re.compile(
    r"(?<![A-Za-z0-9-])(?:[A-Z]{2}-\d+|SD\d+-\d+|SD-\d+|S\d+\.\d+|P[1-5])(?![A-Za-z0-9-])"
)


def _chapters(design_dir: Path) -> list[Path]:
    return sorted((design_dir / "chapters").glob("*.md"))


def design_rules(design_dir: Path) -> dict[str, tuple[str, int]]:
    """Design rule "N.M" -> (file relative to the design folder, line). Chapters 01 to 15 only."""
    rules: dict[str, tuple[str, int]] = {}
    for path in _chapters(design_dir):
        m = _CHAPTER_FILE.match(path.name)
        if not m or not 1 <= int(m.group(1)) <= 15:
            continue
        chapter = int(m.group(1))
        pattern = re.compile(rf"^(?:\*\*)?({chapter}\.\d+)(?:\*\*)? ")
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            rule = pattern.match(line)
            if rule and rule.group(1) not in rules:
                rules[rule.group(1)] = (path.relative_to(design_dir).as_posix(), number)
    return rules


def round_ids(design_dir: Path) -> set[str]:
    """Every round ID token found in the design copy's chapters."""
    found: set[str] = set()
    for path in _chapters(design_dir):
        found.update(_ROUND_ID.findall(path.read_text(encoding="utf-8")))
    return found
