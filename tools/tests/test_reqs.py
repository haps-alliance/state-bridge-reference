"""The requirement parser."""
from __future__ import annotations

from sbtools import reqs

from conftest import write

GOOD_REQ = (
    "**SB-0612** [Provisional: RQ-6] The OIS SHALL refuse a request whose `exp` is not exactly `iat` + 30 s.\\\n"
    "*Source: design 6.1–6.3; decision 0004, 0012; TS-5, SD6-4* · *Verified by: TV-AQ-014, TV-AQ-015*\n"
)


def parse(tmp_path, body: str):
    path = write(tmp_path, "r.md", "# R\n\n*Normative. Working draft for discussion.*\n\n" + body)
    return reqs.parse_requirements(path)


def test_req_parser_fields(tmp_path):
    found, problems = parse(tmp_path, GOOD_REQ)
    assert problems == []
    (r,) = found
    assert r.id == "SB-0612" and r.provisional == "RQ-6" and r.actor == "The OIS"
    assert r.keywords == ["SHALL"]
    assert r.sources.design == ["6.1", "6.2", "6.3"]
    assert r.sources.decisions == ["0004", "0012"]
    assert r.sources.round_ids == ["TS-5", "SD6-4"]
    assert r.verified_by.vectors == ["TV-AQ-014", "TV-AQ-015"]
    assert r.verified_by.planned_suite is None and r.verified_by.untestable_reason is None


def test_req_shall_not_counts_once():
    assert reqs.bcp14_keywords("The OIS SHALL NOT repeat it.") == ["SHALL NOT"]
    assert reqs.bcp14_keywords("A receiver SHOULD NOT wait.") == ["SHOULD NOT"]


def reasons_of(tmp_path, text: str) -> set[str]:
    _, problems = parse(tmp_path, text)
    return {p.reason for p in problems}


def test_req_two_keywords(tmp_path):
    bad = GOOD_REQ.replace("refuse a request", "refuse and MAY ignore a request")
    assert reasons_of(tmp_path, bad) == {"req-keyword-count"}


def test_req_actor(tmp_path):
    assert reasons_of(tmp_path, GOOD_REQ.replace("The OIS SHALL", "The client SHALL")) == {"req-actor"}


def test_req_lowercase_shall(tmp_path):
    bad = GOOD_REQ.replace("refuse a request", "refuse a request and shall log it")
    assert reasons_of(tmp_path, bad) == {"req-lowercase-shall"}


def test_req_other_codes(tmp_path):
    assert reasons_of(tmp_path, GOOD_REQ.replace("\\\n", " ")) == {"req-two-lines"}
    assert reasons_of(tmp_path, GOOD_REQ.replace("* · *Verified", "* *Verified")) == {"req-separator"}
    assert reasons_of(tmp_path, GOOD_REQ.replace("design 6.1–6.3", "desgin 6.1")) == {"req-source"}
    assert reasons_of(tmp_path, GOOD_REQ.replace("TV-AQ-014, TV-AQ-015", "TV-XX-014")) == {"req-verified"}
    assert reasons_of(tmp_path, GOOD_REQ.replace("[Provisional: RQ-6]", "[Prov: x]")) == {"req-provisional"}
    assert reasons_of(tmp_path, GOOD_REQ.replace("The OIS SHALL", "The OIS MUST")) == {"req-actor", "req-keyword-count"}


def test_req_list_signer_is_no_actor(tmp_path):
    """Decision 0028 removed the role: a requirement opening with it has no valid actor."""
    bad = GOOD_REQ.replace("The OIS SHALL", "The list signer SHALL")
    assert reasons_of(tmp_path, bad) == {"req-actor"}
