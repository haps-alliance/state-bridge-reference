"""Shared helpers: run a check as a subprocess, copy the good fixture tree, edit files."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parent.parent
REPO = TOOLS.parent
GOOD = TOOLS / "tests" / "fixtures" / "good"
TERMS_FIXTURE = TOOLS / "tests" / "fixtures" / "terms"
sys.path.insert(0, str(TOOLS))

# The canary is written backwards here so that this file does not contain it.
CANARY = "xqzyranacxqz"[::-1]


def run_module(module: str, *args: str, home: Path | None = None) -> tuple[int, str]:
    """Run `python -m <module>` with PYTHONPATH=tools. Returns (exit code, stdout + stderr)."""
    env = {**os.environ, "PYTHONPATH": str(TOOLS)}
    env.pop("SB_LOCAL_TERMS", None)
    # A fake HOME keeps the developer's local terms list out of the tests; Chrome stays findable.
    env.setdefault("PUPPETEER_CACHE_DIR", str(Path.home() / ".cache" / "puppeteer"))
    env["HOME"] = str(home or Path(os.environ.get("TMPDIR", "/tmp")) / "sb-no-home")
    proc = subprocess.run(
        [sys.executable, "-m", module, *args], capture_output=True, text=True, encoding="utf-8", env=env, cwd=TOOLS,
    )
    return proc.returncode, proc.stdout + proc.stderr


def check(name: str, root: Path, *args: str) -> tuple[int, str]:
    return run_module(f"checks.{name}", "--root", str(root), *args)


def reasons(output: str) -> set[str]:
    """The reason codes in a check's output (second field of each finding line)."""
    found = set()
    for line in output.splitlines():
        parts = line.split(": ", 2)
        if len(parts) == 3 and " " not in parts[1]:
            found.add(parts[1])
    return found


@pytest.fixture
def good(tmp_path: Path) -> Path:
    """A fresh copy of the good tree, outside the repository."""
    dest = tmp_path / "repo"
    shutil.copytree(GOOD, dest)
    return dest


def edit(root: Path, relpath: str, old: str, new: str) -> None:
    path = root / relpath
    text = path.read_text(encoding="utf-8")
    assert old in text, f"{old!r} not in {relpath}"
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def write(root: Path, relpath: str, text: str) -> Path:
    path = root / relpath
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def trace(root: Path, *args: str, refresh: bool = True) -> tuple[int, str]:
    """Run the traceability check on a copy of the good tree; the matrix is regenerated first."""
    constants = ["--constants", str(root / "constants.py")]
    if refresh:
        check("traceability", root, "--write", *constants)
    return check("traceability", root, *constants, *args)
