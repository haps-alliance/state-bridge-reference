"""The reference is written from the specification: it never reaches for the tools, and the core has no clock."""

import ast
import json
import re
from pathlib import Path

REFERENCE = Path(__file__).resolve().parents[1]
SCHEMAS = REFERENCE.parent / "spec" / "schemas"
PROTOCOL_SCHEMAS = ("common", "lists", "messages", "audit")
# String literals that equal a payload field name and name no payload field: (file under sbref, literal) -> what it is.
NOT_PAYLOAD_FIELDS = {
    ("params.py", "vertices"): "the unit of P-25, as the table of section 14 writes it",
    ("conformance/context.py", "name"): "a key of pki.json, the index of the test PKI",
    ("conformance/kinds/id_query.py", "aircraft"): "a key of a vector's expected result: whether an area's gives one",
    ("client/rerun.py", "operator"): "why a data client drops a flight: an operator its receipt does not record",
    ("conformance/runner.py", "role"): "a key of a vector's manifest entry: the role (ois or client) the vector tests",
    ("lab/kit.py", "role"): "a key of a participant's config: its role, ois or client",
    ("run/__main__.py", "role"): "a key of a participant's config: its role, ois or client",
    ("run/config.py", "role"): "a key of a participant's config: its role, ois or client",
    ("run/picture.py", "simulated"): "a key of the picture's own flight and area rows, which the client shows",
    ("run/picture.py", "status_remark"): "a key of the picture's own flight rows, which the client shows",
}
AUTHORITY_MAIN = "sbref/authority/__main__.py"
FORBIDDEN_IMPORTS = ["sb" + "tools", "import " + "checks", "from " + "checks", "tools" + "/"]
FORBIDDEN_IN_CORE = [
    "time" + ".time", "datetime" + ".now", "utc" + "now", "ran" + "dom", "url" + "lib", "req" + "uests", "soc" + "ket",
    "op" + "en(",
]


def _py_files() -> list[Path]:
    return [p for p in REFERENCE.rglob("*.py") if "__pycache__" not in p.parts]


def test_no_tools_import() -> None:
    files = _py_files()
    assert len(files) > 10
    for path in files:
        text = path.read_text(encoding="utf-8")
        for word in FORBIDDEN_IMPORTS:
            assert word not in text, f"{path.relative_to(REFERENCE)} contains {word}"


def test_core_reads_no_clock() -> None:
    core = [p for p in _py_files() if "sbref" in p.parts and "conformance" not in p.parts and "run" not in p.parts and "lab" not in p.parts]
    assert {p.name for p in core} >= {"jose.py", "params.py", "schemas.py"}
    for path in core:
        if path.relative_to(REFERENCE).as_posix() == AUTHORITY_MAIN:
            continue  # the one place the authority tool reads the clock: `now` and the UUIDs are made here and passed in
        text = path.read_text(encoding="utf-8")
        for word in FORBIDDEN_IN_CORE:
            if word == "op" + "en(" and path.name == "schemas.py":
                continue
            assert not re.search(re.escape(word), text), f"{path.name} contains {word}"


def _property_names(node: object, found: set[str]) -> set[str]:
    """Every property name a schema defines, at any depth."""
    if isinstance(node, dict):
        properties = node.get("properties")
        if isinstance(properties, dict):
            found.update(properties)
        for value in node.values():
            _property_names(value, found)
    elif isinstance(node, list):
        for value in node:
            _property_names(value, found)
    return found


def _names_under(folder: str) -> set[str]:
    """The property names of every schema file under one folder of spec/schemas."""
    found: set[str] = set()
    for path in sorted((SCHEMAS / folder).rglob("*.json")):
        _property_names(json.loads(path.read_text(encoding="utf-8")), found)
    return found


def payload_only_names() -> set[str]:
    """The field names that only the payload schemas define (decision 0068)."""
    protocol: set[str] = set()
    for folder in PROTOCOL_SCHEMAS:
        protocol |= _names_under(folder)
    return _names_under("payloads") - protocol


def test_payload_names_stay_in_the_adapter() -> None:
    guarded = payload_only_names()
    assert {"lat", "lng", "vertices", "outline_polygon", "icao_address"} <= guarded
    assert not {"region", "regions", "state", "version", "flight_id"} & guarded
    sbref = REFERENCE / "sbref"
    files = [p for p in sbref.rglob("*.py") if "__pycache__" not in p.parts and p != sbref / "payloads.py"]
    assert len(files) > 10
    found = set()
    for path in files:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value in guarded:
                found.add((path.relative_to(sbref).as_posix(), node.value))
    assert found == set(NOT_PAYLOAD_FIELDS), sorted(found ^ set(NOT_PAYLOAD_FIELDS))


def test_only_the_authority_command_line_reads_the_clock() -> None:
    """The exemption above is for one file, and that file is the only one of the package that needs it."""
    package = REFERENCE / "sbref" / "authority"
    reading = [p.name for p in package.glob("*.py") if "time" + ".time" in p.read_text(encoding="utf-8")]
    assert reading == ["__main__.py"]
