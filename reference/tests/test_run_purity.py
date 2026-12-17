"""The runtime keeps the core's rule where it can: every decision is a pure step that takes `now`; the clock, the random
source and the sockets are read in four places only."""

import re
from pathlib import Path

RUN = Path(__file__).resolve().parents[1] / "sbref" / "run"
PURE = ("refresh.py", "ois_duty.py", "poller.py", "picture.py", "reactions.py", "node.py")
FORBIDDEN = [r"time\.time", r"import ran" + "dom", r"\bran" + r"dom\.", r"url" + r"lib", r"soc" + r"ket", r"\bop" + r"en\(", r"time\.sleep", r"datetime\.now"]
ALLOWED_TO_READ_THE_CLOCK = {"clock.py", "__main__.py"}
ALLOWED_TO_USE_SOCKETS = {"transport.py", "server.py"}


def test_the_decisions_read_no_clock_no_random_source_and_no_socket() -> None:
    for name in PURE:
        text = (RUN / name).read_text(encoding="utf-8")
        for word in FORBIDDEN:
            assert not re.search(word, text), f"{name} contains {word}"


def test_only_the_edges_touch_the_clock_and_the_network() -> None:
    for path in sorted(RUN.glob("*.py")):
        text = path.read_text(encoding="utf-8")
        if path.name not in ALLOWED_TO_READ_THE_CLOCK:
            assert "time" + ".time()" not in text and "time" + ".sleep" not in text, path.name
        if path.name not in ALLOWED_TO_USE_SOCKETS:
            assert "import soc" + "ket" not in text and "http." + "client" not in text and "import ss" + "l" not in text, path.name


def test_a_signing_key_is_read_from_the_key_file_only() -> None:
    for path in sorted(RUN.glob("*.py")):
        if path.name != "config.py":
            assert "load_pem_private_key" not in path.read_text(encoding="utf-8"), path.name


def test_the_lab_reads_the_clock_in_its_command_line_only() -> None:
    lab = RUN.parent / "lab"
    for path in sorted(lab.glob("*.py")):
        if path.name != "__main__.py":
            assert "time" + ".time()" not in path.read_text(encoding="utf-8"), path.name
