"""The content of the example answers: the verifier computes each answer from its request and agrees with it.

`make schemas` tests an example's schema and signature; this tests what it says. For each example of type
`sb-area-response+jwt` or `sb-id-response+jwt` whose recipe names the request it answers, the verifier's own computation
(the ("ois", "area-query") or ("ois", "id-query") entry of DISPATCH) runs on that request, in the base context of the suite
(its first vector that uses the base context unchanged) and at the time of that vector, the time the examples are
generated at. What the verifier computes is compared with what the example claims, as a vector's expected outcome is."""
from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

from sbtools import payloads
from sbtools.paths import vectors_dir
from sbtools.verifier import DISPATCH, compare, held

from . import common

CHECK = "schemas"
REASON = "example-content"
# typ of the answer -> the suite whose base context it is checked in, and the kind of vector it is computed as
ANSWERS = {
    "sb-area-response+jwt": ("aq", "area-query"),
    "sb-id-response+jwt": ("id", "id-query"),
}


def _expected_area(claims: dict) -> dict:
    applied = claims["area_applied"]
    flights, credentials, areas = payloads.expected_ids(claims)
    return {
        "outcome": "accepted", "status": 200, "boundary_map": claims["boundary_map"],
        "items": applied["items"], "chains": applied["chains"], "accepted": claims["accepted"],
        "warnings": claims["warnings"], "operators": claims["operators"], "truncated": claims["truncated"],
        "flights": flights,
        "flight_credentials": credentials,
        "cooperative_zones": [{"zone": area, "extends_beyond": beyond} for area, beyond in areas],
        "relied_on": claims["relied_on"],
    }


def _expected_id(claims: dict) -> dict:
    results = []
    for r in claims["results"]:
        mapped = {"id": r.get("flight_id", r.get("zone_id")), "status": r["status"]}
        for key in ("credentials", "by"):
            if key in r:
                mapped[key] = r[key]
        results.append(mapped)
    return {"outcome": "accepted", "status": 200, "accepted": claims["accepted"], "warnings": claims["warnings"],
            "results": results, "relied_on": claims["relied_on"]}


EXPECTED: dict[str, Callable[[dict], dict]] = {"sb-area-response+jwt": _expected_area, "sb-id-response+jwt": _expected_id}


def _template(root: Path, suite: str, kind: str) -> dict | None:
    """The first vector of the suite of this kind that uses the suite's base context as it is."""
    cases_path = vectors_dir(root) / "suites" / suite / "cases.json"
    if not cases_path.is_file():
        return None
    for case in json.loads(cases_path.read_text(encoding="utf-8"))["cases"]:
        if case.get("kind") == kind and case.get("role") == "ois" and case.get("context") == "base" and "context_set" not in case:
            path = vectors_dir(root) / "suites" / suite / f"{case['id']}.json"
            return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None
    return None


def check(root: Path, report: Callable[[str], None] | None = None) -> list[common.Finding]:
    """Findings for every example answer the verifier does not reproduce; report gets one line per example checked."""
    recipes_path = root / "spec" / "examples" / "recipes.json"
    if not recipes_path.is_file():
        return []
    recipes = json.loads(recipes_path.read_text(encoding="utf-8"))["examples"]
    typ_of = {r["name"]: r.get("typ") for r in recipes}
    findings: list[common.Finding] = []
    for recipe in recipes:
        typ = recipe.get("typ")
        if typ not in ANSWERS or "answers" not in recipe:
            continue
        suite, kind = ANSWERS[typ]
        name = recipe["name"]
        folder = root / "spec" / "examples"
        claims_path = folder / typ.removesuffix("+jwt") / f"{name}.claims.json"
        request_path = folder / typ_of[recipe["answers"]].removesuffix("+jwt") / f"{recipe['answers']}.jws"
        shown = common.rel(root, claims_path)
        template = _template(root, suite, kind)
        if template is None or not claims_path.is_file() or not request_path.is_file():
            findings.append(common.Finding(CHECK, REASON, shown, 1, f"{name}: cannot be checked: the answer, its request or the {suite} base context is missing"))
            continue
        vector = json.loads(json.dumps(template))
        vector["input"]["body"] = request_path.read_text(encoding="ascii").strip()
        try:
            claims = json.loads(claims_path.read_text(encoding="utf-8"))
            differences = compare(EXPECTED[typ](claims), DISPATCH[("ois", kind)](vector, held.load(vector, root)))
        except Exception as e:  # a verifier fault or an answer that lacks a member is a finding on that example
            differences = [f"the check failed: {type(e).__name__}: {e}"]
        if differences:
            findings.append(common.Finding(CHECK, REASON, shown, 1, f"{name}: {differences[0]}"[:600]))
        elif report:
            report(f"examples content: {name} ({typ.removesuffix('+jwt')}) agrees with the verifier on the request {recipe['answers']}")
    return findings

