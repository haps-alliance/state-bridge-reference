"""Rendering mermaid diagrams to SVG with mmdc, cached by content."""
from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

TOOLS = Path(__file__).resolve().parent.parent
REPO = TOOLS.parent
MMDC = TOOLS / "node_modules" / ".bin" / "mmdc"
PUPPETEER_CONFIG = TOOLS / "puppeteer-config.json"
# Theme and font: a system font, so that text is measured at render time in the font it is shown in.
MERMAID_CONFIG = TOOLS / "mermaid-config.json"
DEFAULT_CACHE = REPO / "build" / "mermaid"


class RenderError(Exception):
    pass


def mmdc_version() -> str:
    pkg = TOOLS / "node_modules" / "@mermaid-js" / "mermaid-cli" / "package.json"
    if not pkg.is_file():
        raise RenderError("mermaid-cli is not installed: run make setup")
    return str(json.loads(pkg.read_text(encoding="utf-8"))["version"])


def cache_path(source: str, cache_dir: Path = DEFAULT_CACHE) -> Path:
    config = MERMAID_CONFIG.read_text(encoding="utf-8") if MERMAID_CONFIG.is_file() else ""
    key = hashlib.sha256((source + "\0" + mmdc_version() + "\0" + config).encode("utf-8")).hexdigest()
    return cache_dir / f"{key}.svg"


def render(source: str, cache_dir: Path = DEFAULT_CACHE) -> str:
    """The SVG text for a diagram. Raises RenderError with mmdc's message on failure."""
    cached = cache_path(source, cache_dir)
    if cached.is_file():
        return cached.read_text(encoding="utf-8")
    if not MMDC.is_file():
        raise RenderError("mmdc is not installed: run make setup")
    with tempfile.TemporaryDirectory() as tmp:
        src, out = Path(tmp) / "in.mmd", Path(tmp) / "out.svg"
        src.write_text(source + "\n", encoding="utf-8")
        proc = subprocess.run(
            [str(MMDC), "-p", str(PUPPETEER_CONFIG), "-c", str(MERMAID_CONFIG), "-i", str(src), "-o", str(out), "-q"],
            capture_output=True, text=True, encoding="utf-8",
        )
        if proc.returncode != 0 or not out.is_file():
            message = (proc.stderr or proc.stdout).strip().splitlines()
            raise RenderError(" ".join(message[:3]) or "mmdc failed")
        svg = out.read_text(encoding="utf-8")
    cache_dir.mkdir(parents=True, exist_ok=True)
    cached.write_text(svg, encoding="utf-8")
    return svg
