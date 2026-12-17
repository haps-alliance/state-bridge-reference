"""Traceability: requirements, design rules, vectors, parameters and the matrix (section 3.2.7)."""
from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

from sbtools import mdtext, reqs
from sbtools.design import design_rules, round_ids
from sbtools.outline import OUTLINE, SpecFile, design_rules_for, expected_block_prefixes, rule_key
from sbtools.paths import design_dir, spec_dir, vectors_dir

from . import common

CHECK = "traceability"
KEPT_HEADING = "Design rules kept informative"
MATRIX = "spec/traceability/matrix.md"
MANIFEST_NAME = (vectors_dir(Path(".")) / "manifest.json").as_posix()
STRAY = re.compile(r"\b(SHALL NOT|SHALL|SHOULD NOT|SHOULD|MAY|MUST NOT|MUST|REQUIRED|RECOMMENDED|OPTIONAL)\b")
PARAM_HEADER = ("ID", "Parameter", "Value", "Unit", "Design", "Used by")


def kept_informative(path: Path) -> list[tuple[int, str]]:
    """(line, rule) for each design rule named in the kept-informative table, ranges expanded."""
    result: list[tuple[int, str]] = []
    for table in mdtext.tables(path):
        if table.heading != KEPT_HEADING:
            continue
        for row, line in list(zip(table.rows, table.row_lines))[1:]:
            for item in row[0].split(", "):
                try:
                    for rule in reqs._expand_rule(item.strip()):
                        result.append((line, rule))
                except ValueError:
                    result.append((line, item.strip()))
    return result


def load_manifest(root: Path) -> dict[str, list[str]] | None:
    """Each vector's ID and the requirements it covers."""
    path = vectors_dir(root) / "manifest.json"
    if not path.is_file():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    return {v["id"]: list(v.get("covers", [])) for v in data.get("vectors", [])}


def parse_number(text: str) -> int | float:
    cleaned = text.replace(",", "").strip()
    return float(cleaned) if "." in cleaned else int(cleaned)


def load_constants_module(path: Path):
    spec = importlib.util.spec_from_file_location("sb_constants", path)
    if spec is None or spec.loader is None:
        raise common.UsageError(f"cannot load constants: {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_constants(path: Path) -> dict[str, tuple[int | float, str]]:
    return dict(load_constants_module(path).PARAMETERS)


class State:
    """Everything parsed from the specification, shared by the steps."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.spec = spec_dir(root)
        self.findings: list[common.Finding] = []
        self.files: list[tuple[SpecFile, Path, str | None]] = []   # outline file, path, status
        self.reqs: list[tuple[SpecFile, reqs.Requirement]] = []
        self.spans: dict[Path, list[tuple[int, int]]] = {}

    def add(self, reason: str, path: Path | str, line: int, message: str) -> None:
        shown = path if isinstance(path, str) else common.rel(self.root, path)
        self.findings.append(common.Finding(CHECK, reason, shown, line, message))


def parse_all(st: State) -> None:
    for sf in OUTLINE:
        path = st.spec / sf.path
        if not path.is_file():
            continue
        st_ = mdtext.status(path)
        st.files.append((sf, path, st_))
        if st_ is None:
            st.add("status-line", path, 1, "the first paragraph after the title must be one of the three status lines")
        if st_ not in ("normative", "stub", "partial"):
            continue
        found, problems = reqs.parse_requirements(path)
        for p in problems:
            st.add(p.reason, path, p.line, p.message)
        st.spans[path] = [(p.line, p.end) for p in reqs.requirement_paragraphs(path)]
        st.reqs.extend((sf, r) for r in found)


def check_ids(st: State) -> None:
    first: dict[str, tuple[Path, int]] = {}
    for sf, r in st.reqs:
        path = st.spec / sf.path
        if r.id in first:
            other = first[r.id]
            st.add("duplicate-id", path, r.line, f"{r.id} is also defined at {common.rel(st.root, other[0])}:{other[1]}")
        else:
            first[r.id] = (path, r.line)
        digits = r.id[3:]
        if sf.block is None or digits[:2] not in expected_block_prefixes(sf.block):
            owner = "no requirements" if sf.block is None else f"SB-{sf.block}00 to SB-{sf.block}99 and SB-{int(sf.block) + 50}00 to SB-{int(sf.block) + 50}99"
            st.add("id-out-of-block", path, r.line, f"{r.id} is outside the block of this file ({owner})")


def check_sources_and_vectors(st: State, strict: bool) -> None:
    ddir = design_dir(st.root)
    rules = design_rules(ddir) if ddir.is_dir() else {}
    rounds = round_ids(ddir) if ddir.is_dir() else set()
    manifest = load_manifest(st.root)
    for sf, r in st.reqs:
        path = st.spec / sf.path
        for rule in r.sources.design:
            if rule not in rules:
                st.add("unknown-design-rule", path, r.line, f"{r.id} cites design {rule}, which is not in the design copy")
        for rid in r.sources.round_ids:
            if rid not in rounds:
                st.add("unknown-round-id", path, r.line, f"{r.id} cites {rid}, which is not in the design copy")
        for number in r.sources.decisions:
            if not list((st.spec / "decisions").glob(f"{number}-*.md")):
                st.add("unknown-decision", path, r.line, f"{r.id} cites decision {number}, which has no record in spec/decisions")
        for vector in r.verified_by.vectors:
            if manifest is None or vector not in manifest:
                st.add("unknown-vector", path, r.line, f"{r.id} lists {vector}, which is not in {MANIFEST_NAME}")
        if strict and r.verified_by.planned_suite:
            st.add("planned-vector", path, r.line, f"{r.id} is verified by a planned vector (TV-{r.verified_by.planned_suite})")
    known = {r.id for _, r in st.reqs}
    for vector, covers in (manifest or {}).items():
        for rid in covers:
            if rid not in known:
                st.add("unknown-requirement", MANIFEST_NAME, 0, f"{vector} covers {rid}, which is no requirement")
    if not strict:
        return
    for sf, r in st.reqs:
        path = st.spec / sf.path
        for vector, covers in (manifest or {}).items():
            if r.id in covers and vector not in r.verified_by.vectors:
                st.add("covers-not-listed", path, r.line, f"{vector} covers {r.id}, whose Verified by does not name it")
        for vector in r.verified_by.vectors:
            if manifest is not None and vector in manifest and r.id not in manifest[vector]:
                st.add("listed-not-covered", path, r.line, f"{r.id} names {vector}, which does not cover it")


def check_coverage_and_keywords(st: State) -> dict[str, set[str]]:
    """Coverage per normative file; returns the kept-informative rules per file path."""
    ddir = design_dir(st.root)
    all_rules = set(design_rules(ddir)) if ddir.is_dir() else set()
    kept_by_file: dict[str, set[str]] = {}
    for sf, path, status in st.files:
        # A partly written file's kept-informative table counts, for the matrix and the
        # foreign-rule check; only its coverage is not yet required.
        kept = kept_informative(path) if status in ("normative", "partial") else []
        kept_by_file[sf.path] = {rule for _, rule in kept}
        if status not in ("normative", "partial"):
            continue
        spans = st.spans.get(path, [])
        for line, text in mdtext.prose_segments(path):
            if any(a <= line < b for a, b in spans):
                continue
            m = STRAY.search(text)
            if m:
                st.add("stray-keyword", path, line, f"the keyword {m.group(1)} appears outside a requirement")
        selected = design_rules_for(sf, all_rules)
        for line, rule in kept:
            if rule not in selected:
                st.add("foreign-informative-rule", path, line, f"design {rule} is not one of the rules this file covers")
        if status != "normative":
            continue
        cited = {rule for _, r in st.reqs for rule in r.sources.design}
        for rule in sorted(selected - cited - kept_by_file[sf.path], key=rule_key):
            st.add("uncovered-design-rule", path, 0, f"design {rule} is neither cited by a requirement nor listed as kept informative")
    return kept_by_file


def parameters_tables(spec: Path) -> tuple[Path, list[mdtext.Table]] | None:
    """Every table of 14-parameters.md whose first header cell is ID: the
    parameters may be grouped under several headings, one table each."""
    path = spec / "14-parameters.md"
    if not path.is_file():
        return None
    return path, [t for t in mdtext.tables(path) if t.rows and t.rows[0][:1] == ("ID",)]


def check_parameters(st: State, constants_path: Path) -> None:
    found = parameters_tables(st.spec)
    if found is None or not constants_path.is_file():
        return
    path, tables = found
    status = next((s for sf, _, s in st.files if sf.path == "14-parameters.md"), None)
    if not tables:
        if status == "normative":
            st.add("parameter-missing", path, 0, "no parameter table (header | ID | Parameter | Value | Unit | Design | Used by |)")
        return
    for table in tables:
        if table.rows[0] != PARAM_HEADER:
            st.add("parameter-mismatch", path, table.line, "the table header must be | ID | Parameter | Value | Unit | Design | Used by |")
            return
    constants = load_constants(constants_path)
    seen: set[str] = set()
    rows = [pair for table in tables for pair in list(zip(table.rows, table.row_lines))[1:]]
    for row, line in rows:
        pid = row[0]
        if pid in seen:
            st.add("parameter-mismatch", path, line, f"{pid} appears twice")
            continue
        seen.add(pid)
        try:
            value, unit = parse_number(row[2]), row[3]
        except ValueError:
            st.add("parameter-mismatch", path, line, f"{pid}: the value {row[2]!r} is not a number")
            continue
        if pid not in constants:
            st.add("parameter-missing", path, line, f"{pid} is in the table but not in constants.py")
        elif constants[pid] != (value, unit):
            st.add("parameter-mismatch", path, line, f"{pid}: the table says {value} {unit}, constants.py says {constants[pid][0]} {constants[pid][1]}")
    for pid in sorted(set(constants) - seen):
        st.add("parameter-missing", path, 0, f"{pid} is in constants.py but not in the table")


CODE_WORD = re.compile(r"[a-z]+(?:-[a-z]+)*")


def first_code(cell: str) -> str | None:
    """The code a cell of plain text opens with, if it opens with one."""
    m = CODE_WORD.match(cell.strip())
    return m.group(0) if m else None


def codes_of(cell: str) -> list[str]:
    """The codes a cell of plain text lists: its comma-separated items that are one code each, a parenthesis left out."""
    return [item.strip() for item in re.sub(r"\([^)]*\)", "", cell).split(",") if CODE_WORD.fullmatch(item.strip())]


def section9_codes(spec: Path) -> tuple[Path, dict[str, object], dict[str, int]] | None:
    """The four lists of codes that section 9's tables give, and the line of each table: the error codes with their HTTP
    status and class, the warnings, the sub-reasons (the cell of the `credential-rejected` row) and the fault-report codes."""
    path = spec / "09-errors.md"
    if not path.is_file():
        return None
    found: dict[str, object] = {}
    lines: dict[str, int] = {}
    for table in mdtext.tables(path):
        head = table.rows[0] if table.rows else ()
        body = list(zip(table.rows, table.row_lines))[1:]
        if head[:2] == ("Code", "HTTP"):
            errors: dict[str, tuple[int, str]] = {}
            for row, _ in body:
                code = first_code(row[0])
                if code and row[1].isdigit():
                    errors[code] = (int(row[1]), row[4].strip().lower())
            found["errors"], lines["errors"] = errors, table.line
        elif head[:1] == ("Warning or code",):
            warnings, sub_reasons, drops = [], [], []
            for row, _ in body:
                code = first_code(row[0])
                if code:
                    warnings.append(code)
                    if code == "credential-rejected":
                        sub_reasons = codes_of(row[1])
                    if code == "region-dropped":
                        drops = re.findall(r"(?:^|;\s*)([a-z]+(?:-[a-z]+)*):", row[1])
            found["warnings"], found["sub-reasons"], found["drops"] = warnings, sub_reasons, drops
            lines["warnings"] = lines["sub-reasons"] = lines["drops"] = table.line
        elif head[:2] == ("Code", "The message reported"):
            found["fault"] = [code for row, _ in body if (code := first_code(row[0]))]
            lines["fault"] = table.line
    return path, found, lines


def check_codes(st: State, constants_path: Path) -> None:
    """The lists of codes in constants.py are section 9's tables, as the parameters are section 14's: the tools hold the codes
    of V0 once (decision 0064), and compare a V0 sender's codes with them (sbtools.codes)."""
    found = section9_codes(st.spec)
    if found is None or not constants_path.is_file():
        return
    path, tables, lines = found
    module = load_constants_module(constants_path)
    held = {"errors": dict(module.ERROR_CODES), "warnings": list(module.WARNING_CODES), "sub-reasons": list(module.SUB_REASONS),
            "fault": list(module.FAULT_REPORT_CODES),
            "drops": list(module.DROP_REASONS)}
    names = {"errors": "error codes", "warnings": "warnings", "sub-reasons": "sub-reasons", "fault": "fault-report codes", "drops": "drop reasons"}
    for key, label in names.items():
        if key not in tables:
            st.add("code-mismatch", path, 0, f"section 9 has no table of the {label}")
            continue
        theirs, ours = tables[key], held[key]
        if key != "errors" and len(theirs) != len(set(theirs)):
            st.add("code-mismatch", path, lines[key], f"a code appears twice in the table of the {label}")
        for code in sorted(set(ours) - set(theirs)):
            st.add("code-mismatch", path, lines[key], f"the {label[:-1] if label.endswith('s') else label} {code!r} is in constants.py but not in section 9's table")
        for code in sorted(set(theirs) - set(ours)):
            st.add("code-mismatch", path, lines[key], f"the {label[:-1] if label.endswith('s') else label} {code!r} is in section 9's table but not in constants.py")
        if key == "errors":
            for code in sorted(set(ours) & set(theirs)):
                if ours[code] != theirs[code]:
                    st.add("code-mismatch", path, lines[key], f"{code}: the table says HTTP {theirs[code][0]}, class {theirs[code][1]}; constants.py says HTTP {ours[code][0]}, class {ours[code][1]}")


def matrix_text(st: State, kept_by_file: dict[str, set[str]]) -> str:
    ddir = design_dir(st.root)
    rules = design_rules(ddir) if ddir.is_dir() else {}
    citing: dict[str, list[reqs.Requirement]] = {}
    for _, r in st.reqs:
        for rule in r.sources.design:
            citing.setdefault(rule, []).append(r)
    informative = set().union(*kept_by_file.values()) if kept_by_file else set()
    out = [
        "# Traceability matrix",
        "",
        "*Informative. Working draft for discussion.*",
        "",
        "This file is generated by `make trace-write` from the requirements and the design rules. It must not be edited by hand.",
    ]
    for chapter in range(1, 14):
        chapter_rules = sorted((r for r in rules if rule_key(r)[0] == chapter), key=rule_key)
        if not chapter_rules:
            continue
        out += ["", f"## Design chapter {chapter}", "", "| Design rule | Requirements | Vectors |", "| --- | --- | --- |"]
        for rule in chapter_rules:
            rs = sorted(citing.get(rule, []), key=lambda r: r.id)
            if rs:
                ids = ", ".join(r.id for r in rs)
                vectors = sorted({v for r in rs for v in r.verified_by.vectors})
                if any(r.verified_by.planned_suite for r in rs):
                    vectors.append("planned")
                if not vectors:
                    vectors = ["not testable"]
                out.append(f"| {rule} | {ids} | {', '.join(vectors)} |")
            elif rule in informative:
                out.append(f"| {rule} | informative | — |")
            else:
                out.append(f"| {rule} | — | — |")
    return "\n".join(out) + "\n"


def check_matrix(st: State, kept_by_file: dict[str, set[str]], write: bool) -> None:
    path = st.root / MATRIX
    expected = matrix_text(st, kept_by_file)
    if write:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(expected, encoding="utf-8")
        print(f"wrote {MATRIX}")
        return
    if not path.is_file():
        st.add("stale-matrix", MATRIX, 0, "the matrix does not exist; run make trace-write")
    elif path.read_text(encoding="utf-8") != expected:
        st.add("stale-matrix", MATRIX, 0, "the matrix is out of date; run make trace-write")


def covering(manifest: dict[str, list[str]] | None) -> dict[str, list[str]]:
    """Requirement ID to the sorted vectors that cover it."""
    found: dict[str, list[str]] = {}
    for vector, covers in (manifest or {}).items():
        for rid in covers:
            found.setdefault(rid, []).append(vector)
    return {rid: sorted(vs) for rid, vs in found.items()}


def write_verified(st: State) -> list[str]:
    """Set the Verified by of each requirement some vector covers to those vectors; the lines printed, one per change."""
    cover = covering(load_manifest(st.root))
    printed: list[str] = []
    for sf, path, status in st.files:
        if status not in ("normative", "partial"):
            continue
        lines = path.read_text(encoding="utf-8").splitlines(keepends=True)  # as mdtext.source_lines numbers them
        edited = False
        for r in (r for f, r in st.reqs if f is sf):
            vectors = cover.get(r.id)
            if r.verified_by.untestable_reason is not None:
                if vectors:
                    printed.append(f"conflict {r.id}: covered by {', '.join(vectors)}, but marked not testable; left as it is")
                continue
            if not vectors:
                if r.verified_by.vectors:
                    printed.append(f"uncovered {r.id}: lists {', '.join(r.verified_by.vectors)}, none of which covers it; left as it is")
                continue
            new = ", ".join(vectors)
            if new == r.raw_verified:
                continue
            index = r.line  # the second line of the requirement: r.line is the first, 1-based
            suffix = f"*Verified by: {r.raw_verified}*"
            body = lines[index].rstrip("\r\n")
            ending = lines[index][len(body):]
            if not body.endswith(suffix):
                raise common.UsageError(f"{common.rel(st.root, path)}:{r.line}: cannot find the Verified by of {r.id}")
            lines[index] = body[: -len(suffix)] + f"*Verified by: {new}*" + ending
            edited = True
            printed.append(f"{r.id}: {r.raw_verified} -> {new}")
        if edited:
            path.write_text("".join(lines), encoding="utf-8")
    return printed


def check(root: Path, strict: bool = False, constants: Path | None = None, write: bool = False) -> list[common.Finding]:
    st = State(root)
    parse_all(st)
    check_ids(st)
    check_sources_and_vectors(st, strict)
    kept = check_coverage_and_keywords(st)
    check_parameters(st, constants or root / "tools" / "sbtools" / "constants.py")
    check_codes(st, constants or root / "tools" / "sbtools" / "constants.py")
    check_matrix(st, kept, write)
    return st.findings


def main(argv: list[str]) -> int:
    parser = common.base_parser(__doc__ or CHECK)
    parser.add_argument("--strict", action="store_true",
                        help="a planned vector is a finding, and so is a disagreement between the manifest and Verified by")
    parser.add_argument("--write-verified", action="store_true",
                        help="set each covered requirement's Verified by to the vectors that cover it")
    parser.add_argument("--constants", help="constants.py to compare with the parameter table")
    parser.add_argument("--write", action="store_true", help="regenerate the matrix")
    args = parser.parse_args(argv)
    root = common.get_root(args.root)
    constants = Path(args.constants) if args.constants else None
    if args.write_verified:
        st = State(root)
        parse_all(st)
        for line in write_verified(st):
            print(line)
        return 0
    findings = check(root, args.strict, constants, args.write)
    return 0 if args.write else common.finish(findings)


if __name__ == "__main__":
    common.run(main)
