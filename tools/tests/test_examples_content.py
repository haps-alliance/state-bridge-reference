"""The content check of the example answers (inside make schemas): the verifier reproduces what each answer claims."""
from __future__ import annotations

import json

from checks import examples_content
from conftest import REPO, check
from protocol_helpers import copy_tree

AREA = "spec/examples/sb-area-response/ois-x-one-region-kept.claims.json"
ID = "spec/examples/sb-id-response/ois-x-identified.claims.json"


def test_the_content_check_passes_on_the_tree_and_names_each_example():
    rc, out = check("schemas", REPO)
    assert rc == 0, out
    lines = [line for line in out.splitlines() if line.startswith("examples content: ")]
    assert [line.split()[2] for line in lines] == ["ois-x-one-region-kept", "ois-x-identified"], out


def test_the_content_check_fails_naming_the_example_when_the_answer_gains_a_flight(tmp_path):
    root = copy_tree(tmp_path / "repo")
    path = root / AREA
    claims = json.loads(path.read_text(encoding="utf-8"))
    # A flight the verifier does not return for this request.
    extra = json.loads(json.dumps(claims["flights"][0]))
    extra["position"]["flight_id"] = "00000000-0000-4000-8000-0000000000f2"
    claims["flights"].append(extra)
    path.write_text(json.dumps(claims, indent=2), encoding="utf-8")
    failing = [str(f) for f in examples_content.check(root)]
    assert len(failing) == 1 and "example-content" in failing[0], failing
    assert "ois-x-one-region-kept" in failing[0] and "flights" in failing[0], failing


def test_the_content_check_fails_when_an_extends_beyond_flag_is_wrong(tmp_path):
    root = copy_tree(tmp_path / "repo")
    path = root / AREA
    claims = json.loads(path.read_text(encoding="utf-8"))
    claims["cooperative_zones"][0]["extends_beyond"] = False
    path.write_text(json.dumps(claims, indent=2), encoding="utf-8")
    failing = [str(f) for f in examples_content.check(root)]
    assert len(failing) == 1 and "ois-x-one-region-kept" in failing[0] and "cooperative_zones" in failing[0], failing


def test_the_content_check_fails_when_an_identification_result_changes(tmp_path):
    root = copy_tree(tmp_path / "repo")
    path = root / ID
    claims = json.loads(path.read_text(encoding="utf-8"))
    claims["results"][0]["status"] = "not-available"
    path.write_text(json.dumps(claims, indent=2), encoding="utf-8")
    failing = [str(f) for f in examples_content.check(root)]
    assert len(failing) == 1 and "ois-x-identified" in failing[0] and "results" in failing[0], failing
