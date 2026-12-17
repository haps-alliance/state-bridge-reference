"""Shared pieces of the checks: findings, printing, exit codes, the authored-file walker."""
from __future__ import annotations

import argparse
import fnmatch
import os
import sys
from dataclasses import dataclass
from pathlib import Path

from sbtools.paths import repo_root

# Directories skipped wherever they occur.
SKIP_ANYWHERE = {".git", ".venv", "node_modules", "__pycache__", ".pytest_cache"}
# Paths (relative to the root, POSIX) skipped as whole trees.
SKIP_TREES = (
    "build",
    ".claude",
    "state-bridge-v0-design",
    "phase-4-notes",
    "spec/informative/design",
    "spec/informative/concept-notes",
    "spec/informative/superseded",
    "tools/tests/fixtures",
)
# Single files and file patterns skipped.
SKIP_FILES = (
    "spec/informative/reviews/gemini-review.md",
)
# Governance text this project must not restyle: authored, but exempt from style checks.
GOVERNANCE = ("GOVERNANCE.md", "NOTICE.md")
# The public repositories' own files: their links resolve only in the exported trees, where
# tools/release/export.py --check runs the link and typography checks on them.
RELEASE_TEMPLATES = "tools/release/"


class UsageError(Exception):
    """A usage or environment problem: the check exits 2."""


@dataclass(frozen=True)
class Finding:
    check: str
    reason: str
    path: str
    line: int
    message: str

    def __str__(self) -> str:
        return f"{self.check}: {self.reason}: {self.path}:{self.line}: {self.message}"


def rel(root: Path, path: Path) -> str:
    return path.resolve().relative_to(root.resolve()).as_posix()


def _is_binary(path: Path) -> bool:
    try:
        with path.open("rb") as f:
            return b"\0" in f.read(8192)
    except OSError:
        return True


def authored_files(
    root: Path,
    suffixes: tuple[str, ...] | None = None,
    names: tuple[str, ...] = (),
    skip_governance: bool = False,
) -> list[Path]:
    """Every authored file under root (section 1.1), filtered by suffix or exact file name."""
    root = root.resolve()
    result: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        here = Path(dirpath)
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_ANYWHERE and rel(root, here / d) not in SKIP_TREES
        )
        for name in sorted(filenames):
            path = here / name
            r = rel(root, path)
            if any(fnmatch.fnmatch(r, pattern) for pattern in SKIP_FILES):
                continue
            if skip_governance and (r in GOVERNANCE or r.startswith(RELEASE_TEMPLATES)):
                continue
            if suffixes is not None and not (path.suffix in suffixes or name in names):
                continue
            if _is_binary(path):
                continue
            result.append(path)
    return result


def base_parser(description: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--root", help="repository root (default: this checkout)")
    return parser


def finish(findings: list[Finding]) -> int:
    """Print findings and return the exit code."""
    for finding in findings:
        print(finding)
    return 1 if findings else 0


def run(main_fn) -> None:  # type: ignore[no-untyped-def]
    """Run a check's main(), mapping UsageError and unreadable files to exit 2."""
    try:
        code = main_fn(sys.argv[1:])
    except UsageError as e:
        print(f"error: {e}", file=sys.stderr)
        code = 2
    except (OSError, UnicodeDecodeError) as e:
        print(f"error: {e}", file=sys.stderr)
        code = 2
    sys.exit(code)


def get_root(arg: str | None) -> Path:
    root = repo_root(arg)
    if not root.is_dir():
        raise UsageError(f"not a directory: {root}")
    return root
