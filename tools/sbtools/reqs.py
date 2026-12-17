"""Parsing requirements: one paragraph of two lines joined by a backslash hard break."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from . import mdtext

ACTORS = (
    "The OIS", "A data client", "A receiver", "A sender", "A participant",
    "An issuer", "A tester",
)
SUITES = ("ENV", "PKI", "AUTH", "LIST", "CI", "AQ", "ID", "ERR", "VER")
KEYWORD = re.compile(r"\b(SHALL NOT|SHALL|SHOULD NOT|SHOULD|MAY)\b")
FORBIDDEN_KEYWORD = re.compile(r"\b(MUST NOT|MUST|REQUIRED|RECOMMENDED|OPTIONAL)\b")
LOWERCASE_SHALL = re.compile(r"\bshall\b")
ROUND_ID = re.compile(r"[A-Z]{2}-\d+|SD\d+-\d+|SD-\d+|S\d+\.\d+|P[1-5]")
VECTOR_ID = re.compile(rf"TV-(?:{'|'.join(SUITES)})-\d{{3}}")

_START = re.compile(r"^\*\*(SB-\d{4})\*\*")
_FIRST = re.compile(r"^\*\*(SB-\d{4})\*\*(?: (\[[^\]]*\]))? (.*)\\$")
_PROVISIONAL = re.compile(r"\[Provisional: ((?:[A-Z]{2}-\d+|SD\d+-\d+|S\d+\.\d+|P[1-5])(?:, (?:[A-Z]{2}-\d+|SD\d+-\d+|S\d+\.\d+|P[1-5]))*)\]")
_SECOND = re.compile(r"^\*Source: (.*?)\*( · |[^*]*?)\*Verified by: (.*)\*$")
_CODE_SPAN = re.compile(r"`[^`]*`")


@dataclass
class Sources:
    design: list[str] = field(default_factory=list)
    decisions: list[str] = field(default_factory=list)
    round_ids: list[str] = field(default_factory=list)


@dataclass
class VerifiedBy:
    vectors: list[str] = field(default_factory=list)
    planned_suite: str | None = None
    untestable_reason: str | None = None


@dataclass
class Requirement:
    id: str
    file: str
    line: int
    provisional: str | None
    text: str
    sources: Sources
    verified_by: VerifiedBy
    raw_source: str
    raw_verified: str
    actor: str = ""
    keywords: list[str] = field(default_factory=list)


@dataclass
class Problem:
    reason: str
    line: int
    message: str


def bcp14_keywords(text: str) -> list[str]:
    """BCP 14 keyword phrases in capitals, "SHALL NOT" counted once."""
    return KEYWORD.findall(_CODE_SPAN.sub("", text))


def _expand_rule(item: str) -> list[str]:
    m = re.fullmatch(r"(\d+)\.(\d+)", item)
    if m:
        return [item]
    m = re.fullmatch(r"(\d+)\.(\d+)–(\d+)\.(\d+)", item)
    if not m:
        raise ValueError(f"not a design rule or range: {item!r}")
    c1, a, c2, b = m.groups()
    if c1 != c2 or int(b) < int(a):
        raise ValueError(f"bad design rule range: {item!r}")
    return [f"{c1}.{n}" for n in range(int(a), int(b) + 1)]


def parse_sources(text: str) -> Sources:
    """Parse the text after "Source: ". Raises ValueError on bad input."""
    result = Sources()
    if not text.strip():
        raise ValueError("empty source")
    for part in text.split("; "):
        if part.startswith("design "):
            for item in part[len("design "):].split(", "):
                result.design.extend(_expand_rule(item))
        elif part.startswith("decision "):
            for item in part[len("decision "):].split(", "):
                if not re.fullmatch(r"\d{4}", item):
                    raise ValueError(f"not a decision number: {item!r}")
                result.decisions.append(item)
        else:
            for item in part.split(", "):
                if not ROUND_ID.fullmatch(item):
                    raise ValueError(f"not a round ID: {item!r}")
                result.round_ids.append(item)
    return result


def parse_verified(text: str) -> VerifiedBy:
    """Parse the text after "Verified by: ". Raises ValueError on bad input."""
    suites = "|".join(SUITES)
    m = re.fullmatch(rf"TV-({suites}) \(planned\)", text)
    if m:
        return VerifiedBy(planned_suite=m.group(1))
    m = re.fullmatch(r"not testable by vector \((.+)\)", text)
    if m and m.group(1).strip():
        return VerifiedBy(untestable_reason=m.group(1).strip())
    items = text.split(", ")
    if all(VECTOR_ID.fullmatch(i) for i in items):
        return VerifiedBy(vectors=items)
    raise ValueError(f"cannot read Verified by: {text!r}")


def requirement_paragraphs(path: Path) -> list[mdtext.Para]:
    """Paragraphs that begin like a requirement (bold SB- number), well formed or not."""
    return [p for p in mdtext.paragraphs(path) if _START.match(p.lines[0])]


def parse_requirements(path: Path) -> tuple[list[Requirement], list[Problem]]:
    reqs: list[Requirement] = []
    problems: list[Problem] = []
    for para in requirement_paragraphs(path):
        req_id = _START.match(para.lines[0]).group(1)  # type: ignore[union-attr]

        def problem(reason: str, message: str) -> None:
            problems.append(Problem(reason, para.line, f"{req_id}: {message}"))

        if len(para.lines) != 2 or not para.lines[0].endswith("\\"):
            problem("req-two-lines", "a requirement is two lines joined by a backslash hard break")
            continue
        first = _FIRST.match(para.lines[0])
        if not first:
            problem("req-two-lines", "the first line must end with a backslash after the text")
            continue
        tag, text = first.group(2), first.group(3)
        provisional = None
        if tag is not None:
            pm = _PROVISIONAL.fullmatch(tag)
            if pm:
                provisional = pm.group(1)
            else:
                problem("req-provisional", f"malformed provisional tag {tag}")
        elif text.startswith("["):
            problem("req-provisional", "malformed provisional tag")

        actor = next((a for a in ACTORS if text.startswith(a + " ")), "")
        if not actor:
            problem("req-actor", "the text must open with a fixed actor phrase, such as “The OIS”")
        else:
            after = text[len(actor) + 1:]
            if not KEYWORD.match(after):
                problem("req-actor", "the actor phrase must be followed directly by the keyword")
        keywords = bcp14_keywords(text)
        if len(keywords) != 1:
            problem("req-keyword-count", f"exactly one keyword phrase is required, found {len(keywords)}")
        if FORBIDDEN_KEYWORD.search(_CODE_SPAN.sub("", text)):
            problem("req-keyword-count", "MUST, REQUIRED, RECOMMENDED and OPTIONAL are not used")
        if LOWERCASE_SHALL.search(_CODE_SPAN.sub("", text)):
            problem("req-lowercase-shall", "lowercase “shall” in a requirement")

        second = _SECOND.match(para.lines[1])
        raw_source = raw_verified = ""
        sources = Sources()
        verified = VerifiedBy()
        if not para.lines[1].startswith("*Source: "):
            problem("req-source", "the second line must start with *Source: …*")
        elif not second:
            if "*Verified by: " not in para.lines[1]:
                problem("req-verified", "the second line has no *Verified by: …*")
            else:
                problem("req-source", "cannot read the second line")
        else:
            raw_source, sep, raw_verified = second.group(1), second.group(2), second.group(3)
            if sep != " · ":
                problem("req-separator", "Source and Verified by are joined by space, middle dot, space")
            try:
                sources = parse_sources(raw_source)
            except ValueError as e:
                problem("req-source", str(e))
            try:
                verified = parse_verified(raw_verified)
            except ValueError as e:
                problem("req-verified", str(e))
        reqs.append(Requirement(
            req_id, path.name, para.line, provisional, text, sources, verified,
            raw_source, raw_verified, actor, keywords,
        ))
    return reqs, problems
