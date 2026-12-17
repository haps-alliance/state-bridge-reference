"""The comparison of an outcome with the expected one, one test per sentence of the README's section."""

import pytest

from sbref.conformance.compare import SET_KEYS, differences


def test_only_expected_keys() -> None:
    assert differences({"a": 1}, {"a": 1, "extra": 2}) == []
    out = differences({"a": 1, "b": 2}, {"a": 1})
    assert len(out) == 1 and out[0].startswith("b")


def test_nested_objects_exact() -> None:
    assert differences({"o": {"a": 1}}, {"o": {"a": 1}}) == []
    assert differences({"o": {"a": 1, "b": 2}}, {"o": {"b": 2, "a": 1}}) == []
    assert differences({"o": {"a": 1}}, {"o": {"a": 1, "x": 2}})
    assert differences({"o": {"a": 1, "b": 2}}, {"o": {"a": 1}})


@pytest.mark.parametrize("key", ["items", "credentials", "authorizations"])
def test_ordered_lists(key: str) -> None:
    assert differences({key: [1, 2]}, {key: [1, 2]}) == []
    assert differences({key: [1, 2]}, {key: [2, 1]})


def test_chain_authorizations_stay_ordered() -> None:
    a = {"chains": [{"authorizations": ["x", "y"]}]}
    assert differences(a, {"chains": [{"authorizations": ["x", "y"]}]}) == []
    assert differences(a, {"chains": [{"authorizations": ["y", "x"]}]})


def test_chain_regions_are_a_set() -> None:
    a = {"chains": [{"regions": ["XAAA", "XBBB"], "capped": ["XAAA", "XCCC"], "authorizations": ["x"]}]}
    b = {"chains": [{"regions": ["XBBB", "XAAA"], "capped": ["XCCC", "XAAA"], "authorizations": ["x"]}]}
    assert differences(a, b) == []
    assert differences(a, {"chains": [{"regions": ["XBBB"], "capped": [], "authorizations": ["x"]}]})


def test_rejected_is_a_set() -> None:
    a, b = {"jti": "1", "reason": "expired"}, {"jti": "2", "reason": "revoked"}
    assert differences({"rejected": [a, b]}, {"rejected": [b, a]}) == []
    assert differences({"rejected": [a, b]}, {"rejected": [b, b]})


def test_expected_null_equals_absent() -> None:
    assert differences({"fault_report": None}, {}) == []
    assert differences({"fault_report": None}, {"fault_report": None}) == []
    assert differences({"fault_report": None}, {"fault_report": "malformed"})
    assert differences({"fault_report": "malformed"}, {})


def test_nested_sets_and_ordered_lists() -> None:
    receipt = {"receipt": {"operators": ["a", "b"], "versions": [{"core": "0.1"}, {"core": "0.0"}]}}
    swapped = {"receipt": {"operators": ["b", "a"], "versions": [{"core": "0.1"}, {"core": "0.0"}]}}
    assert differences(receipt, swapped) == []
    assert differences(receipt, {"receipt": {"operators": ["a", "b"], "versions": [{"core": "0.0"}, {"core": "0.1"}]}})
    assert differences({"versions": [{"core": "0.0"}, {"core": "0.1"}]}, {"versions": [{"core": "0.1"}, {"core": "0.0"}]}) == []
    assert differences({"fault_reports": [{"endpoints": ["u", "v"]}]}, {"fault_reports": [{"endpoints": ["v", "u"]}]}) == []
    assert differences({"alert": {"regions": ["A", "B"]}}, {"alert": {"regions": ["B", "A"]}}) == []


def test_results_entries_compare_on_the_expected_keys() -> None:
    want = {"results": [{"id": "f", "status": "identified"}]}
    assert differences(want, {"results": [{"id": "f", "status": "identified", "aircraft": True}]}) == []
    assert differences(want, {"results": [{"id": "f", "status": "not-available"}]})
    assert differences({"results": [{"id": "a"}, {"id": "b"}]}, {"results": [{"id": "b"}, {"id": "a"}]})


@pytest.mark.parametrize("key", SET_KEYS)
def test_set_lists(key: str) -> None:
    assert len(SET_KEYS) == 17
    assert differences({key: [{"a": 1}, {"b": 2}]}, {key: [{"b": 2}, {"a": 1}]}) == []
    assert differences({key: [{"a": 1}, {"b": 2}]}, {key: [{"b": 2}, {"a": 9}]})
    assert differences({key: [1, 2]}, {key: [1, 2, 3]})


def test_relied_on_lists_are_sets() -> None:
    exp = {"relied_on": {"authority_statements": [{"issuer": "a", "seq": 1}, {"issuer": "b", "seq": 2}], "crls": []}}
    same = {"relied_on": {"authority_statements": [{"issuer": "b", "seq": 2}, {"issuer": "a", "seq": 1}], "crls": []}}
    assert differences(exp, same) == []
    inner = [{"issuer": "b", "seq": 2, "x": 1}, {"issuer": "a", "seq": 1}]
    extra = {"relied_on": {"authority_statements": inner, "crls": []}}
    assert differences(exp, extra)
    assert differences(exp, {"relied_on": {"authority_statements": exp["relied_on"]["authority_statements"]}})


def test_warnings_multiset() -> None:
    w1, w2 = {"code": "truncated", "count": 1}, {"code": "region-dropped", "reason": "capped", "index": 0}
    assert differences({"warnings": [w1, w2]}, {"warnings": [w2, w1]}) == []
    assert differences({"warnings": [w1, w2]}, {"warnings": [w1, w1, w2]})
    assert differences({"warnings": [w1, w1, w2]}, {"warnings": [w1, w2, w2]})


def test_scalars_exact() -> None:
    assert differences({"s": 200}, {"s": "200"})
    assert differences({"s": True}, {"s": 1})
    assert differences({"s": 1}, {"s": True})
    assert differences({"s": 1}, {"s": 1.0}) == []
    assert differences({"s": "a"}, {"s": "b"})
    assert differences({"s": None}, {"s": None}) == []
    assert differences({"s": 0}, {"s": False})
