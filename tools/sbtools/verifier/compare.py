"""Compare an expected outcome with a computed one (section 9.3)."""
from __future__ import annotations

import json
from collections import Counter

# The vectors' README, "Comparing an outcome". First-level lists no requirement orders: sets, compared whatever their order.
SET_KEYS = {"flights", "accepted", "cooperative_zones", "anomalies", "check_ins", "check_outs", "allowed_by",
            "unauthorized", "fault_reports", "rejected", "chains", "level_not_met", "stale_view", "dropped",
            "authorizations_rejected", "operators", "versions"}
# Lists that are sets wherever they appear below the first level: the regions and capped of a chain, the addresses and
# operators of a check-in owed, the operators and operator_entries of a receipt, the endpoints of a fault report, the regions of an alert.
NESTED_SET_KEYS = {"regions", "capped", "addresses", "operators", "operator_entries", "endpoints"}
MULTISET_KEYS = {"warnings"}
# Lists a requirement orders: items (the request's), results, the credentials of a flight or a result, the authorizations
# of a chain, versions. They are compared in order, whole.
ORDERED_KEYS = {"items", "results", "credentials", "authorizations"}  # and the `versions` of a receipt, below the first level


def _canon(x) -> str:
    return json.dumps(x, sort_keys=True, ensure_ascii=False)


def _norm(x):
    """The value with every list that is a set below the first level sorted, wherever it appears."""
    if isinstance(x, dict):
        return {k: (sorted((_norm(i) for i in v), key=_canon) if k in NESTED_SET_KEYS and isinstance(v, list) else _norm(v))
                for k, v in x.items()}
    if isinstance(x, list):
        return [_norm(i) for i in x]
    return x


# What of an identified result is compared (README, "Where each key of an expected outcome is read"): its ID, status, credentials
# and `by`; `aircraft` only where the expected result states it. The Identification a result carries is not compared.


def _project_results(expected: list, computed: list) -> list:
    out = []
    for i, got in enumerate(computed):
        want = expected[i] if i < len(expected) and isinstance(expected[i], dict) else {}
        out.append({k: v for k, v in got.items() if k != "identification" and (k != "aircraft" or "aircraft" in want)}
                   if isinstance(got, dict) else got)
    return out


def _same_set(expected: list, computed: list) -> str | None:
    e, c = {_canon(_norm(x)) for x in expected}, {_canon(_norm(x)) for x in computed}
    if e == c:
        return None
    return f"missing {sorted(e - c)[:5]}, unexpected {sorted(c - e)[:5]}"


def compare(expected: dict, computed: dict) -> list[str]:
    """The differences, empty when they agree. A key absent from expected is not compared."""
    diffs = []
    for key, want in expected.items():
        if want is None:  # an expected null equals an absent key
            if computed.get(key) is not None:
                diffs.append(f"{key}: expected null, computed {_canon(computed[key])[:300]}")
            continue
        if key not in computed:
            diffs.append(f"{key}: expected {_canon(want)}, computed nothing")
            continue
        got = computed[key]
        if key in SET_KEYS:
            d = _same_set(want, got)
        elif key in MULTISET_KEYS:
            d = None if Counter(map(_canon, want)) == Counter(map(_canon, got)) else f"expected {_canon(want)}, computed {_canon(got)}"
        elif key == "relied_on":
            d = None
            if set(want) != set(got):
                d = f"keys differ: {sorted(want)} / {sorted(got)}"
            else:
                for sub, v in want.items():
                    s = _same_set(v, got[sub]) if isinstance(v, list) else (None if v == got[sub] else f"expected {v}, computed {got[sub]}")
                    if s:
                        d = f"{sub}: {s}"
                        break
        elif key == "results":
            d = None if _canon(_norm(want)) == _canon(_norm(_project_results(want, got))) else f"expected {_canon(want)[:300]}, computed {_canon(got)[:300]}"
        elif key == "receipt" and isinstance(want, dict) and isinstance(got, dict):
            # `operator_entries` of a receipt is compared only where the expected receipt states it (README).
            shown = {k: v for k, v in got.items() if k != "operator_entries" or "operator_entries" in want}
            d = None if _canon(_norm(want)) == _canon(_norm(shown)) else f"expected {_canon(want)[:300]}, computed {_canon(got)[:300]}"
        elif key == "flight_credentials":
            d = None
            if set(want) != set(got):
                d = f"flights differ: {sorted(set(want) ^ set(got))[:5]}"
            else:
                bad = [f for f in want if want[f] != got[f]]
                if bad:
                    d = f"credentials of {bad[:3]} differ: expected {want[bad[0]]}, computed {got[bad[0]]}"
        else:
            d = None if _canon(_norm(want)) == _canon(_norm(got)) else f"expected {_canon(want)[:300]}, computed {_canon(got)[:300]}"
        if d:
            diffs.append(f"{key}: {d}")
    return diffs
