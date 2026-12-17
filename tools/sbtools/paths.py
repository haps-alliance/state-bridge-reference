"""Locations in the repository."""
from __future__ import annotations

from pathlib import Path


def repo_root(override: str | None = None) -> Path:
    """The repository root: the --root argument if given, else two levels above this file."""
    if override:
        return Path(override).resolve()
    return Path(__file__).resolve().parent.parent.parent


def spec_dir(root: Path) -> Path:
    return root / "spec"


def vectors_dir(root: Path) -> Path:
    """The test vectors, which are specification (decision 0046). Every path to them goes through here."""
    return spec_dir(root) / "test-vectors"


def design_dir(root: Path) -> Path:
    return root / "spec" / "informative" / "design"


# Counsel's licence notice for the specification, in LICENSES/.
SPEC_NOTICE = "LicenseRef-Cooperative-Bridge-Specification.md"


def licences_dir(root: Path) -> Path:
    return root / "LICENSES"
