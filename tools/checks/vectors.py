"""The generated files are what the generator produces, and the verifier agrees with every vector."""
from __future__ import annotations

import json
from pathlib import Path

from sbtools import codes, generate
from sbtools.paths import vectors_dir
from sbtools.verifier import compare, compute

from . import common

CHECK = "vectors"


def _extras(root: Path, expected: set[str]) -> list[str]:
    """Files in the generated trees that the generator does not produce."""
    found: list[str] = []
    trees = [root / t for t in generate.GENERATED_TREES]
    examples = root / "spec" / "examples"
    if examples.is_dir():
        trees += [p for p in examples.iterdir() if p.is_dir()]
    for tree in trees:
        if tree.is_dir():
            found += [common.rel(root, p) for p in tree.rglob("*") if p.is_file() and p.name != ".DS_Store"]
    suites = root / generate.SUITE_DIR
    if suites.is_dir():
        found += [common.rel(root, p) for p in suites.rglob("TV-*.json")]
    return sorted(set(found) - expected)


def check(root: Path, suite: str | None = None) -> list[common.Finding]:
    findings: list[common.Finding] = []
    if suite is not None and suite not in generate.SUITES:
        raise common.UsageError(f"unknown suite {suite!r}; the suites are {', '.join(generate.SUITES)}")
    try:
        files = generate.generate(root)
    except (KeyError, ValueError, FileNotFoundError) as e:
        raise common.UsageError(f"cannot regenerate: {type(e).__name__}: {e}") from e
    for rel, data in files.items():
        path = root / rel
        reason = "stale-manifest" if rel == generate.MANIFEST else "regen-diff"
        if not path.is_file():
            findings.append(common.Finding(CHECK, reason, rel, 0, "missing: make regen writes it"))
        elif path.read_bytes() != data:
            findings.append(common.Finding(CHECK, reason, rel, 0, "differs from what make regen writes"))
    for rel in _extras(root, set(files)):
        findings.append(common.Finding(CHECK, "regen-diff", rel, 0, "not produced by make regen"))
    manifest_path = root / generate.MANIFEST
    if manifest_path.is_file():
        vectors = json.loads(manifest_path.read_text(encoding="utf-8")).get("vectors", [])
        for entry in vectors:
            if suite and entry["suite"] != suite:
                continue
            path = vectors_dir(root) / entry["file"]
            if not path.is_file():
                continue  # already a regen-diff
            vector = json.loads(path.read_text(encoding="utf-8"))
            for message in codes.vector_violations(vector):  # SB-0915: a message that names V0 carries V0's codes only
                findings.append(common.Finding(CHECK, "sender-code", common.rel(root, path), 1, message))
            try:
                differences = compare(vector["expected"], compute(vector, root))
            except Exception as e:  # a verifier fault is a finding on that vector
                differences = [f"the verifier failed: {type(e).__name__}: {e}"]
            if differences:
                findings.append(common.Finding(CHECK, "vector-mismatch", common.rel(root, path), 1, "; ".join(differences)[:600]))
    return findings


def main(argv: list[str]) -> int:
    parser = common.base_parser(__doc__ or CHECK)
    parser.add_argument("--suite", help="check only this suite's vectors (default: all)")
    args = parser.parse_args(argv)
    return common.finish(check(common.get_root(args.root), args.suite))


if __name__ == "__main__":
    common.run(main)
