"""Reading Markdown files as tokens: prose, headings, links, diagrams, status line, tables."""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Literal

from markdown_it import MarkdownIt
from markdown_it.token import Token

STATUS_LINES = {
    "*Normative. Working draft for discussion.*": "normative",
    "*Normative. Not yet written: phase 2.*": "stub",
    "*Normative. Partly written: phase 2 completes it.*": "partial",
    "*Informative. Working draft for discussion.*": "informative",
}

# Inline children that are never prose.
EXCLUDED_INLINE = {"code_inline", "html_inline"}
# Inline tokens that carry a content string but are not prose themselves (an image's alt text
# is read through its own children).
NOT_PROSE = {"image", "softbreak", "hardbreak"}

_cache: dict[tuple[str, int], list[Token]] = {}
_md = MarkdownIt("commonmark").enable("table")


def parse(path: Path) -> list[Token]:
    """Block tokens of a Markdown file, cached per path and modification time."""
    path = Path(path)
    key = (str(path), path.stat().st_mtime_ns)
    if key not in _cache:
        _cache[key] = _md.parse(path.read_text(encoding="utf-8"))
    return _cache[key]


def source_lines(path: Path) -> list[str]:
    return Path(path).read_text(encoding="utf-8").splitlines()


def _children(inline: Token) -> list[Token]:
    return inline.children or []


def inline_text(inline: Token) -> str:
    """Plain text of an inline token as rendered: code keeps its content, markup is dropped."""
    out: list[str] = []
    for child in _children(inline):
        if child.type in ("text", "text_special", "code_inline"):
            out.append(child.content)
        elif child.type in ("softbreak", "hardbreak"):
            out.append(" ")
        elif child.type == "image":
            out.append(inline_text(child))
    return "".join(out)


def _walk_inline(inline: Token) -> Iterator[tuple[int, Token]]:
    """Children of an inline token with their 1-based line numbers (images are entered)."""
    line = (inline.map[0] if inline.map else 0) + 1
    stack = [iter(_children(inline))]
    while stack:
        for child in stack[-1]:
            if child.type in ("softbreak", "hardbreak"):
                line += 1
            yield line, child
            if child.type == "image" and child.children:
                stack.append(iter(child.children))
                break
        else:
            stack.pop()


def prose_segments(path: Path) -> Iterator[tuple[int, str]]:
    """(line, text) of every prose fragment: text in paragraphs, headings, table cells and lists."""
    for token in parse(path):
        if token.type != "inline":
            continue
        for line, child in _walk_inline(token):
            if child.type in EXCLUDED_INLINE:
                continue
            if child.content and child.type not in NOT_PROSE:
                yield line, child.content


@dataclass(frozen=True)
class Heading:
    level: int
    text: str
    slug: str
    line: int


def slugify(text: str) -> str:
    """GitHub's heading anchor, before the repeat suffix."""
    kept = "".join(ch for ch in text.lower() if ch.isalnum() or ch in " -_")
    return kept.replace(" ", "-")


def headings(path: Path) -> list[Heading]:
    tokens = parse(path)
    seen: dict[str, int] = {}
    result: list[Heading] = []
    for i, token in enumerate(tokens):
        if token.type != "heading_open":
            continue
        inline = tokens[i + 1]
        text = inline_text(inline).strip()
        base = slugify(text)
        n = seen.get(base, 0)
        seen[base] = n + 1
        slug = base if n == 0 else f"{base}-{n}"
        result.append(Heading(int(token.tag[1]), text, slug, (token.map[0] if token.map else 0) + 1))
    return result


@dataclass(frozen=True)
class Link:
    target: str
    line: int


_REF_DEF = re.compile(r"^ {0,3}\[[^\]]+\]:\s*<?([^\s>]+)>?")


def links(path: Path) -> list[Link]:
    """Inline links, images, and reference definitions."""
    tokens = parse(path)
    result: list[Link] = []
    fenced: set[int] = set()
    for token in tokens:
        if token.type in ("fence", "code_block", "html_block") and token.map:
            fenced.update(range(token.map[0], token.map[1]))
        if token.type != "inline":
            continue
        for line, child in _walk_inline(token):
            if child.type == "link_open":
                href = child.attrGet("href")
                if href is not None:
                    result.append(Link(str(href), line))
            elif child.type == "image":
                src = child.attrGet("src")
                if src is not None:
                    result.append(Link(str(src), line))
    for index, text in enumerate(source_lines(path)):
        if index in fenced:
            continue
        m = _REF_DEF.match(text)
        if m:
            result.append(Link(m.group(1), index + 1))
    return result


@dataclass(frozen=True)
class Mermaid:
    source: str
    line: int
    caption: str | None


def mermaid_blocks(path: Path) -> list[Mermaid]:
    tokens = parse(path)
    result: list[Mermaid] = []
    for i, token in enumerate(tokens):
        if token.type != "fence" or token.info.strip().split(" ")[0] != "mermaid":
            continue
        caption = None
        if i + 2 < len(tokens) and tokens[i + 1].type == "paragraph_open":
            content = tokens[i + 2].content
            if re.fullmatch(r"\*Figure: .+\*", content, flags=re.S):
                caption = content
        result.append(Mermaid(token.content.rstrip("\n"), (token.map[0] if token.map else 0) + 1, caption))
    return result


def status(path: Path) -> Literal["normative", "stub", "partial", "informative", None]:
    """The status line: the first paragraph after the first H1."""
    tokens = parse(path)
    for i, token in enumerate(tokens):
        if token.type == "heading_open" and token.tag == "h1":
            for j in range(i + 3, len(tokens)):
                if tokens[j].type == "paragraph_open":
                    return STATUS_LINES.get(tokens[j + 1].content)  # type: ignore[return-value]
                if tokens[j].type == "heading_open":
                    return None
            return None
    return None


@dataclass(frozen=True)
class Para:
    line: int          # first line, 1-based
    end: int           # one past the last line
    lines: tuple[str, ...]  # raw source lines


def paragraphs(path: Path) -> list[Para]:
    """Top-level paragraphs with their raw source lines."""
    lines = source_lines(path)
    result: list[Para] = []
    for token in parse(path):
        if token.type == "paragraph_open" and token.level == 0 and token.map:
            a, b = token.map
            result.append(Para(a + 1, b + 1, tuple(lines[a:b])))
    return result


@dataclass(frozen=True)
class Table:
    line: int
    rows: tuple[tuple[str, ...], ...]   # header row first; cells as plain text
    heading: str | None                 # text of the nearest heading above
    row_lines: tuple[int, ...] = ()     # 1-based source line of each row


def tables(path: Path) -> list[Table]:
    tokens = parse(path)
    result: list[Table] = []
    current_heading: str | None = None
    rows: list[list[str]] | None = None
    row_lines: list[int] = []
    start = 0
    for i, token in enumerate(tokens):
        if token.type == "heading_open":
            current_heading = inline_text(tokens[i + 1]).strip()
        elif token.type == "table_open":
            rows = []
            row_lines = []
            start = (token.map[0] if token.map else 0) + 1
        elif token.type == "tr_open" and rows is not None:
            rows.append([])
            row_lines.append((token.map[0] if token.map else 0) + 1)
        elif token.type == "inline" and rows is not None and rows:
            rows[-1].append(inline_text(token).strip())
        elif token.type == "table_close" and rows is not None:
            result.append(Table(start, tuple(tuple(r) for r in rows), current_heading, tuple(row_lines)))
            rows = None
    return result
