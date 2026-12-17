"""The runner, on a tiny fake vector tree and on the real one."""

import importlib
import json
import shutil
from collections import Counter
from pathlib import Path

import pytest
from conftest import MINI, VECTORS

from sbref.conformance import runner
from sbref.conformance.runner import Ran, apply_register, integrity, main, open_disagreements, run


def _right(vector: dict, holdings, root) -> Ran:
    return Ran(dict(vector["expected"]))


def _wrong(vector: dict, holdings, root) -> Ran:
    return Ran({"result": "other"})


def _boom(vector: dict, holdings, root) -> Ran:
    raise RuntimeError("boom")


def _status(results: list[runner.Result]) -> dict[str, str]:
    return {r.id: r.status for r in results}


def test_pass_fail_not_implemented() -> None:
    handlers = {("ois", "area-query"): _right, ("ois", "id-query"): _wrong}
    results = run(MINI, handlers=handlers)
    assert _status(results) == {
        "TV-X-001": "passed",
        "TV-X-002": "failed",
        "TV-X-003": "not-implemented",
        "TV-X-004": "not-implemented",
    }
    failed = next(r for r in results if r.id == "TV-X-002")
    assert failed.details and failed.details[0].startswith("result")


def test_exception_is_a_failure() -> None:
    handlers = {("ois", "area-query"): _boom, ("ois", "id-query"): _right}
    results = run(MINI, handlers=handlers)
    assert _status(results)["TV-X-001"] == "failed"
    assert "RuntimeError: boom" in results[0].details[0]
    assert _status(results)["TV-X-002"] == "passed"


def test_sent_violation_fails() -> None:
    def sends_junk(vector: dict, holdings, root) -> Ran:
        return Ran(dict(vector["expected"]), sent=("this is not a compact JWS",))

    results = run(MINI, ids=["TV-X-001"], handlers={("ois", "area-query"): sends_junk})
    assert results[0].status == "failed"
    assert results[0].details


def _copy_mini(tmp_path: Path) -> Path:
    root = tmp_path / "mini"
    shutil.copytree(MINI, root)
    return root


def test_integrity(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert integrity(MINI) == []
    root = _copy_mini(tmp_path)
    (root / "suites" / "x" / "TV-X-004.json").unlink()
    shutil.copy(root / "suites" / "x" / "TV-X-003.json", root / "suites" / "x" / "TV-X-009.json")
    manifest = json.loads((root / "manifest.json").read_text())
    manifest["vectors"][0]["role"] = "client"
    manifest["vectors"].append(dict(manifest["vectors"][1]))
    (root / "manifest.json").write_text(json.dumps(manifest))
    problems = "\n".join(integrity(root))
    assert "TV-X-004" in problems and "does not exist" in problems
    assert "TV-X-009.json" in problems
    assert "role" in problems and "TV-X-001" in problems
    assert "listed 2 times" in problems
    assert main(["--root", str(root)]) == 2


def test_exit_codes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(runner.HANDLERS, ("ois", "area-query"), _right)
    monkeypatch.setitem(runner.HANDLERS, ("ois", "id-query"), _wrong)
    importlib.import_module("sbref.conformance.kinds")  # main() imports it: register first, then leave the pair out
    monkeypatch.delitem(runner.HANDLERS, ("client", "list"), raising=False)
    root = ["--root", str(MINI)]
    assert main(root + ["--id", "TV-X-001"]) == 0
    assert main(root + ["--id", "TV-X-002"]) == 1
    assert main(root + ["--id", "TV-X-003"]) == 0
    assert main(root + ["--id", "TV-X-003", "--strict"]) == 1
    assert main(root + ["--id", "TV-X-001", "--strict"]) == 0


def _register(tmp_path: Path, vector: str) -> list[str]:
    path = tmp_path / "disagreements.json"
    path.write_text(json.dumps({"open": [{"id": "D-99", "vectors": [vector]}]}), encoding="utf-8")
    return ["--root", str(MINI), "--register", str(path)]


def test_open_disagreement_is_not_a_skip(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys) -> None:
    """A listed vector that fails is reported, lets the run pass, and fails it under --strict."""
    monkeypatch.setitem(runner.HANDLERS, ("ois", "area-query"), _right)
    monkeypatch.setitem(runner.HANDLERS, ("ois", "id-query"), _wrong)
    listed = _register(tmp_path, "TV-X-002")
    assert main(listed + ["--id", "TV-X-002"]) == 0
    out = capsys.readouterr().out
    assert "DISAGREEMENT TV-X-002: open as D-99" in out and "result" in out  # its differences are still printed
    assert main(listed + ["--id", "TV-X-002", "--strict"]) == 1
    assert main(["--root", str(MINI), "--register", str(tmp_path / "none.json"), "--id", "TV-X-002"]) == 1


def test_a_listed_vector_that_passes_fails_the_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """The register cannot outlive its disagreement: once the vector passes, the entry must go."""
    monkeypatch.setitem(runner.HANDLERS, ("ois", "area-query"), _right)
    assert main(_register(tmp_path, "TV-X-001") + ["--id", "TV-X-001"]) == 1


def test_filters(monkeypatch: pytest.MonkeyPatch) -> None:
    assert len(run(MINI, suite="x")) == 4
    assert len(run(MINI, suite="nope")) == 0
    assert [r.id for r in run(MINI, kind="list")] == ["TV-X-003"]


# The vectors that fail after the reference followed the text, each reported with the requirement, the reading of
# the text and what the vector expects. None is left: the two found were defects of the vectors.
REPORTED: set[str] = set()


def test_real_tree() -> None:
    """The runner on the real tree: every vector is implemented. Agreement is the conformance run's to judge."""
    importlib.import_module("sbref.conformance.kinds")
    assert integrity(VECTORS) == []
    results = run(VECTORS)
    assert len(results) == 667
    implemented = [r for r in results if r.status != "not-implemented"]
    kinds = {"list": 64, "boundary-map": 6, "area-query": 225, "check-in": 120, "receipt": 33, "check-in-plan": 17}
    kinds |= {"id-query": 53, "fault-report": 24, "area-answer": 102, "id-answer": 23}
    assert Counter(r.kind for r in implemented) == kinds
    assert Counter(r.status for r in results)["not-implemented"] == 0
    whole = ("list", "boundary-map", "receipt", "check-in-plan", "id-query", "fault-report")
    assert all(r.status == "passed" for r in implemented if r.kind in whole and r.id not in REPORTED)
    assert {r.role for r in implemented if r.kind in ("area-query", "id-query")} == {"ois"}
    assert {r.role for r in implemented if r.kind in ("check-in", "area-answer", "id-answer")} == {"client"}
    assert Counter(r.role for r in implemented if r.kind == "fault-report") == {"ois": 19, "client": 5}
    # Every implemented vector passes, but those of the disagreements still open, and each of those still fails.
    marked = apply_register(results, open_disagreements(runner._default_register()))
    assert {r.id for r in marked if r.status == "failed"} <= REPORTED


# The keys of an outcome that the README of the vectors says where to read (R1-3)


def outcome_of(vector_id: str) -> dict:
    """What the harness reads of the receiver's behaviour for one real vector."""
    from sbref.conformance.context import load_holdings

    importlib.import_module("sbref.conformance.kinds")
    entry = next(e for e in runner._manifest(VECTORS) if e["id"] == vector_id)
    given = json.loads((VECTORS / entry["file"]).read_text(encoding="utf-8"))
    return runner.HANDLERS[(entry["role"], entry["kind"])](given, load_holdings(given, VECTORS), VECTORS).outcome


def test_first_verified_is_the_record_by_jti() -> None:
    """The OIS's record of SB-1025 after the request, by `jti`, for the authorizations the request carried."""
    accepted = outcome_of("TV-AQ-001")
    time = 1793628000
    assert accepted["first_verified"] == {
        "994d0bfd-40b3-445b-ba09-2547740d9535": time, "a05254f8-cf5e-44f2-9050-073961ea2c94": time,
    }
    assert outcome_of("TV-AUTH-001")["first_verified"] == {}  # refused before anything was verified


def test_retry_after_s_is_the_value_of_the_header() -> None:
    for vector_id in ("TV-AQ-015", "TV-AQ-050", "TV-ID-011", "TV-CI-003", "TV-ERR-013"):
        outcome = outcome_of(vector_id)
        assert outcome["retry_after"] is True and isinstance(outcome["retry_after_s"], int)
        assert outcome["retry_after_s"] >= 1, vector_id
    assert "retry_after_s" not in outcome_of("TV-AQ-014")  # no header, no value


def test_jti_recorded_says_whether_the_receiver_holds_it() -> None:
    """The receiver's replay entries after the message: not for a message refused before gate 6 or the per-OIS limit,
    for one refused later, and not for a message whose `jti` cannot be read."""
    assert outcome_of("TV-AQ-014")["jti_recorded"] is False  # refused at gate 5
    assert outcome_of("TV-AQ-016")["jti_recorded"] is False  # too complex: not past the cost limits
    assert outcome_of("TV-AQ-015")["jti_recorded"] is False  # refused for rate
    assert outcome_of("TV-AQ-062")["jti_recorded"] is True  # crossing edges, at the end of gate 6
    assert outcome_of("TV-AQ-017")["jti_recorded"] is True  # refused at gate 7
    assert outcome_of("TV-ENV-029")["jti_recorded"] is False  # a member twice: nothing is read, its `jti` included
    assert outcome_of("TV-CI-029")["jti_recorded"] is True  # a check-in a list refuses, past the per-OIS limit
    assert outcome_of("TV-CI-003")["jti_recorded"] is False  # a check-in refused for rate


def test_a_boundary_map_outcome_carries_its_alert() -> None:
    assert outcome_of("TV-LIST-056")["alert"] == {"code": "not-a-boundary-map", "version": "bm-8"}
    assert outcome_of("TV-LIST-055")["alert"] == {"code": "shape-invalid", "version": "bm-9", "regions": ["XAAA"]}
    assert "alert" not in outcome_of("TV-LIST-034")


def test_an_expected_null_fault_report_is_passed_by_a_receiver_that_owes_none() -> None:
    results = {r.id: r.status for r in run(VECTORS, ids=["TV-ENV-033", "TV-AQ-145", "TV-CI-112"])}
    assert results == {"TV-ENV-033": "passed", "TV-AQ-145": "passed", "TV-CI-112": "passed"}


def test_the_fleet_files_flight_without_a_position_runs_a_query_end_to_end() -> None:
    """A vector whose fleet holds flights with no `position` (TV-AQ-179 and its kind) runs and passes."""
    assert {r.status for r in run(VECTORS, ids=["TV-AQ-178", "TV-AQ-179"])} == {"passed"}
