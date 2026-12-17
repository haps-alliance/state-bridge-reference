"""Comparing an outcome with an expected outcome, as the README of the test vectors sets out."""

from __future__ import annotations

import json

# Lists that are sets at the first level of an outcome, compared whatever their order (README, "Comparing an outcome").
# The `versions` of a refusal are among them; the `versions` of a receipt, below the first level, stay ordered.
SET_KEYS: tuple[str, ...] = (
    "flights",
    "accepted",
    "cooperative_zones",
    "anomalies",
    "check_ins",
    "check_outs",
    "allowed_by",
    "unauthorized",
    "fault_reports",
    "rejected",
    "chains",
    "level_not_met",
    "stale_view",
    "dropped",
    "authorizations_rejected",
    "operators",
    "versions",
)

# Lists that are sets wherever they appear below the first level: the `regions` and `capped` of a chain, the
# `addresses` and `operators` of a check-in owed, the `operators` and `operator_entries` of a receipt, the `endpoints`
# of a fault report, the `regions` of an alert. Every other nested list is compared in order: `items`, `results`, the
# `credentials` of a flight or a result, the `authorizations` of a chain, the `versions` of a receipt.
NESTED_SET_KEYS: frozenset[str] = frozenset(
    {"regions", "capped", "addresses", "operators", "operator_entries", "endpoints"}
)


def _equal(expected: object, actual: object) -> bool:
    """Whole-value equality: exact keys in any order, a list in order unless it is a nested set, equal numbers
    equal, a boolean only a boolean."""
    if isinstance(expected, bool) or isinstance(actual, bool):
        return isinstance(expected, bool) and isinstance(actual, bool) and expected == actual
    if isinstance(expected, dict):
        return (
            isinstance(actual, dict)
            and expected.keys() == actual.keys()
            and all(_member_equal(key, value, actual[key]) for key, value in expected.items())
        )
    if isinstance(expected, list):
        return (
            isinstance(actual, list)
            and len(expected) == len(actual)
            and all(_equal(e, a) for e, a in zip(expected, actual))
        )
    if isinstance(expected, (int, float)):
        return isinstance(actual, (int, float)) and expected == actual
    return type(expected) is type(actual) and expected == actual


def _member_equal(key: str, expected: object, actual: object) -> bool:
    """One member of an object below the first level: a set when its name is a nested set's, else whole."""
    if key in NESTED_SET_KEYS and isinstance(expected, list):
        return isinstance(actual, list) and _same_elements(expected, actual)
    return _equal(expected, actual)


def _same_elements(expected: list, actual: list) -> bool:
    """The two lists hold the same elements, each as many times, in any order."""
    if len(expected) != len(actual):
        return False
    remaining = list(actual)
    for item in expected:
        for index, candidate in enumerate(remaining):
            if _equal(item, candidate):
                del remaining[index]
                break
        else:
            return False
    return True


def _relied_on_equal(expected: object, actual: object) -> bool:
    """An object with exactly the expected keys, each inner list a set of whole elements."""
    if not isinstance(expected, dict) or not isinstance(actual, dict) or expected.keys() != actual.keys():
        return False
    for key, value in expected.items():
        other = actual[key]
        if isinstance(value, list):
            if not isinstance(other, list) or not _same_elements(value, other):
                return False
        elif not _equal(value, other):
            return False
    return True


def _results_equal(expected: object, actual: object) -> bool:
    """The results in order, each entry compared on the keys the expected entry states."""
    if not isinstance(expected, list) or not isinstance(actual, list) or len(expected) != len(actual):
        return False
    for want, got in zip(expected, actual):
        if not isinstance(want, dict) or not isinstance(got, dict):
            return False
        if not all(key in got and _member_equal(key, value, got[key]) for key, value in want.items()):
            return False
    return True


def _value_equal(key: str, expected: object, actual: object) -> bool:
    """Compare the value of one first-level key by the rule for that key."""
    if key in SET_KEYS or key == "warnings":
        return isinstance(expected, list) and isinstance(actual, list) and _same_elements(expected, actual)
    if key == "relied_on":
        return _relied_on_equal(expected, actual)
    if key == "results":
        return _results_equal(expected, actual)
    return _equal(expected, actual)


def _show(value: object) -> str:
    """A value as short JSON for a difference line."""
    text = json.dumps(value, sort_keys=True, ensure_ascii=False)
    return text if len(text) <= 200 else text[:197] + "..."


def differences(expected: dict, outcome: dict) -> list[str]:
    """Each way the outcome departs from expected, one line naming the key; empty means it passes."""
    found = []
    for key, want in expected.items():
        if key not in outcome:
            if want is None:  # an absent key counts as null: how a vector states that no fault report is owed
                continue
            found.append(f"{key}: missing from the outcome, expected {_show(want)}")
        elif not _value_equal(key, want, outcome[key]):
            found.append(f"{key}: expected {_show(want)}, got {_show(outcome[key])}")
    return found
