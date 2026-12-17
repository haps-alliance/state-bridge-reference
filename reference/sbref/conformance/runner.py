"""Runs the test vectors against the reference and reports each outcome."""

from __future__ import annotations

import argparse
import importlib
import json
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from ..state import Holdings
from .compare import differences
from .context import load_holdings
from .sent import violations


@dataclass(frozen=True)
class Ran:
    """What a handler produced: the outcome to compare, and the messages it sent."""

    outcome: dict
    sent: tuple[str | bytes, ...] = ()


Handler = Callable[[dict, Holdings, Path], Ran]
HANDLERS: dict[tuple[str, str], Handler] = {}


@dataclass(frozen=True)
class Result:
    """The result of one vector."""

    id: str
    suite: str
    role: str
    kind: str
    status: str  # "passed" | "failed" | "not-implemented" | "disagreement"
    details: tuple[str, ...]


def _default_root() -> Path:
    """The vectors folder of this repository."""
    return Path(__file__).resolve().parents[3] / "spec" / "test-vectors"


def _default_register() -> Path:
    """The register of the disagreements still open between the reference and the vectors."""
    return Path(__file__).resolve().parents[2] / "disagreements.json"


def _manifest(vectors_root: Path) -> list[dict]:
    """The manifest's vector entries, in order."""
    return json.loads((Path(vectors_root) / "manifest.json").read_text(encoding="utf-8"))["vectors"]


def _judge(vector: dict, ran: Ran) -> tuple[str, ...]:
    """The differences with the expected outcome, then the violations of what was sent."""
    found = differences(vector["expected"], ran.outcome)
    for message in ran.sent:
        found += violations(message)
    return tuple(found)


def _run_one(entry: dict, vectors_root: Path, handler: Handler) -> Result:
    """Run one vector with its handler; any exception is a failure."""
    base = (entry["id"], entry["suite"], entry["role"], entry["kind"])
    try:
        vector = json.loads((Path(vectors_root) / entry["file"]).read_text(encoding="utf-8"))
        ran = handler(vector, load_holdings(vector, vectors_root), Path(vectors_root))
        details = _judge(vector, ran)
    except Exception as exc:  # a failure of one vector must not stop the run
        return Result(*base, "failed", (f"{type(exc).__name__}: {exc}",))
    return Result(*base, "failed" if details else "passed", details)


def run(
    vectors_root: Path,
    *,
    suite: str | None = None,
    kind: str | None = None,
    ids: Sequence[str] = (),
    handlers: Mapping[tuple[str, str], Handler] | None = None,
) -> list[Result]:
    """Run the selected vectors in manifest order; a pair with no handler is not implemented."""
    table = HANDLERS if handlers is None else handlers
    results = []
    for entry in _manifest(vectors_root):
        if (suite and entry["suite"] != suite) or (kind and entry["kind"] != kind) or (ids and entry["id"] not in ids):
            continue
        handler = table.get((entry["role"], entry["kind"]))
        if handler is None:
            results.append(Result(entry["id"], entry["suite"], entry["role"], entry["kind"], "not-implemented", ()))
        else:
            results.append(_run_one(entry, Path(vectors_root), handler))
    return results


def _entry_problems(entry: dict, vectors_root: Path) -> list[str]:
    """Problems of one manifest entry against its file."""
    path = Path(vectors_root) / entry["file"]
    if not path.is_file():
        return [f"{entry['id']}: the manifest names {entry['file']}, which does not exist"]
    try:
        vector = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        return [f"{entry['id']}: {entry['file']} is not JSON: {exc}"]
    return [
        f"{entry['id']}: {field} is {vector.get(field)!r} in the file, {entry[field]!r} in the manifest"
        for field in ("id", "role", "kind")
        if vector.get(field) != entry[field]
    ]


def integrity(vectors_root: Path) -> list[str]:
    """Problems with the tree itself: missing, unlisted or disagreeing vector files, duplicate IDs."""
    root = Path(vectors_root)
    entries = _manifest(root)
    problems: list[str] = []
    for entry in entries:
        problems += _entry_problems(entry, root)
    for vector_id, count in Counter(entry["id"] for entry in entries).items():
        if count > 1:
            problems.append(f"{vector_id}: listed {count} times in the manifest")
    listed = {entry["file"] for entry in entries}
    for path in sorted(root.glob("suites/*/TV-*.json")):
        relative = path.relative_to(root).as_posix()
        if relative not in listed:
            problems.append(f"{relative}: a vector file the manifest does not list")
    return problems


def open_disagreements(register: Path) -> dict[str, str]:
    """The vectors of the disagreements still open, each with the ID of its entry in the agreement report; none without a file."""
    if not register.is_file():
        return {}
    entries = json.loads(register.read_text(encoding="utf-8"))["open"]
    return {vector: entry["id"] for entry in entries for vector in entry["vectors"]}


def apply_register(results: Sequence[Result], listed: Mapping[str, str]) -> list[Result]:
    """A listed vector that fails is an open disagreement, not a failure; one that passes must leave the register.

    This is no skip list: the vector still runs, its differences are still printed, and the run fails as soon as the
    set of failing vectors is not exactly the register.
    """
    marked = []
    for r in results:
        if r.id in listed and r.status == "failed":
            r = Result(r.id, r.suite, r.role, r.kind, "disagreement", (f"open as {listed[r.id]}", *r.details))
        elif r.id in listed and r.status == "passed":
            detail = f"listed as the open disagreement {listed[r.id]} but passes: take it out of the register"
            r = Result(r.id, r.suite, r.role, r.kind, "failed", (detail,))
        marked.append(r)
    return marked


def _tally(results: Sequence[Result]) -> str:
    """One summary line of counts."""
    count = Counter(r.status for r in results)
    return (
        f"passed {count['passed']}, failed {count['failed']}, "
        f"not implemented {count['not-implemented']}, total {len(results)}"
        + (f", open disagreements {count['disagreement']}" if count["disagreement"] else "")
    )


def _report(results: list[Result], verbose: bool) -> None:
    """Print the per-suite, per-kind, failure and total lines."""
    for suite in sorted({r.suite for r in results}):
        print(f"suite {suite}: {_tally([r for r in results if r.suite == suite])}")
    for pair in sorted({(r.role, r.kind) for r in results}):
        print(f"{pair[0]} {pair[1]}: {_tally([r for r in results if (r.role, r.kind) == pair])}")
    for result in results:
        if result.status in ("failed", "disagreement"):
            shown = result.details if verbose else result.details[:2 if result.status == "disagreement" else 1]
            word = "FAILED" if result.status == "failed" else "DISAGREEMENT"
            print(f"{word} {result.id}: " + ("\n    ".join(shown) if shown else "(no detail)"))
    print(f"total: {_tally(results)}")


def main(argv: Sequence[str] | None = None) -> int:
    """Run the harness; exit 2 on a broken tree, 1 on a failure (or, strict, a gap or an open disagreement), else 0."""
    parser = argparse.ArgumentParser(prog="sbref.conformance")
    parser.add_argument("--suite")
    parser.add_argument("--kind")
    parser.add_argument("--id", action="append", default=[], dest="ids")
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--root", type=Path, default=_default_root())
    parser.add_argument("--register", type=Path, default=_default_register())
    args = parser.parse_args(argv)
    importlib.import_module("sbref.conformance.kinds")
    problems = integrity(args.root)
    if problems:
        print("\n".join(problems))
        return 2
    results = run(args.root, suite=args.suite, kind=args.kind, ids=args.ids)
    results = apply_register(results, open_disagreements(args.register))
    _report(results, args.verbose)
    if any(r.status == "failed" for r in results):
        return 1
    return 1 if args.strict and any(r.status in ("not-implemented", "disagreement") for r in results) else 0
