"""What the authority must remember, in one JSON file written atomically.

It holds, for each list the authority publishes: the last `seq` and every version by `seq` (SB-0525, SB-1204); each
authorization it issued: its `jti`, `series`, subject, expiry and the signed object (SB-0302); and what it withdrew
(SB-1010, SB-1013, SB-1014).
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from .. import params

KINDS = ("authority-statement", "data-clients", "revocations")


class LedgerError(ValueError):
    """The ledger would be made to say something an issuer may not."""


@dataclass(frozen=True)
class Issued:
    """One authorization the authority issued."""

    jti: str
    series: str
    sub: str
    exp: int
    jws: str


@dataclass(frozen=True)
class Withdrawn:
    """One withdrawal: a `jti` or a series, and when what it names has expired (None when that is not known)."""

    id: str
    until: int | None


def _empty() -> dict:
    return {
        "seq": {},
        "versions": {kind: {} for kind in KINDS},
        "credentials": [],
        "withdrawn": {"jtis": [], "series": []},
    }


class Ledger:
    """The authority's memory. `save` writes it; nothing else touches the disk."""

    def __init__(self, data: dict | None = None) -> None:
        self._data = data if data is not None else _empty()

    @classmethod
    def load(cls, path: Path) -> Ledger:
        """The ledger at that path; an empty one when the file does not exist yet."""
        path = Path(path)
        if not path.is_file():
            return cls()
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except ValueError as exc:
            raise LedgerError(f"ledger: {path} is not JSON") from exc
        if not isinstance(data, dict) or not {"seq", "versions", "credentials", "withdrawn"} <= set(data):
            raise LedgerError(f"ledger: {path} is not a ledger of this tool")
        return cls(data)

    def save(self, path: Path) -> None:
        """Write the whole ledger to a temporary file beside the path and put it in place in one step."""
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(path.name + ".tmp")
        temporary.write_text(json.dumps(self._data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(temporary, path)

    # The lists

    def last_seq(self, kind: str) -> int | None:
        """The highest `seq` of that kind the authority has signed, or None."""
        return self._data["seq"].get(kind)

    def next_seq(self, kind: str, first: int) -> int:
        """SB-0525, SB-1010: the `seq` of the next version: one above the last, or `first` for the first."""
        last = self.last_seq(kind)
        return first if last is None else last + 1

    def record_list(self, kind: str, seq: int, jws: str) -> None:
        """SB-1204: keep a version by its `seq`; a `seq` not above the last is refused."""
        last = self.last_seq(kind)
        if last is not None and seq <= last:
            raise LedgerError(f"SB-0525: {kind} seq {seq} is not above the last, {last}")
        self._data["seq"][kind] = seq
        self._data["versions"][kind][str(seq)] = jws

    def version(self, kind: str, seq: int) -> str | None:
        """SB-1204: the signed object published of that kind at that `seq`."""
        return self._data["versions"][kind].get(str(seq))

    def versions(self, kind: str) -> dict[int, str]:
        """SB-1204: every version of that kind, by `seq`."""
        return {int(seq): jws for seq, jws in self._data["versions"][kind].items()}

    # Authorizations

    def issued(self) -> tuple[Issued, ...]:
        return tuple(Issued(**item) for item in self._data["credentials"])

    def record_credential(self, item: Issued) -> None:
        """SB-0302: a `jti` is new at each issue."""
        if any(held.jti == item.jti for held in self.issued()):
            raise LedgerError(f"SB-0302: the jti {item.jti} was issued before")
        self._data["credentials"].append(
            {"jti": item.jti, "series": item.series, "sub": item.sub, "exp": item.exp, "jws": item.jws}
        )

    # Withdrawals

    def _until_of(self, selected: list[Issued]) -> int | None:
        return max((item.exp for item in selected), default=None)

    def withdraw_jti(self, jti: str) -> bool:
        """SB-1010: record a withdrawal; False when it was already recorded. A `jti` the ledger never issued is
        kept for good, since nothing says when it expires."""
        if any(item["id"] == jti for item in self._data["withdrawn"]["jtis"]):
            return False
        until = self._until_of([item for item in self.issued() if item.jti == jti])
        self._data["withdrawn"]["jtis"].append({"id": jti, "until": until})
        return True

    def withdraw_series(self, series: str) -> bool:
        """SB-1010: record the withdrawal of a series, until the last credential issued in it has expired."""
        if any(item["id"] == series for item in self._data["withdrawn"]["series"]):
            return False
        until = self._until_of([item for item in self.issued() if item.series == series])
        self._data["withdrawn"]["series"].append({"id": series, "until": until})
        return True

    def jti_withdrawn(self, jti: str) -> bool:
        return any(item["id"] == jti for item in self._data["withdrawn"]["jtis"])

    def series_withdrawn(self, series: str) -> bool:
        """SB-1014: a withdrawal is never taken back, and its record is kept even once it is no longer listed."""
        return any(item["id"] == series for item in self._data["withdrawn"]["series"])

    def withdrawn_series(self) -> tuple[str, ...]:
        return tuple(item["id"] for item in self._data["withdrawn"]["series"])

    def withdrawals(self) -> tuple[tuple[str, Withdrawn], ...]:
        """Every withdrawal on record, as ("jti" or "series", the withdrawal)."""
        found = [("jti", Withdrawn(**item)) for item in self._data["withdrawn"]["jtis"]]
        return tuple(found + [("series", Withdrawn(**item)) for item in self._data["withdrawn"]["series"]])

    def listed(self, now: int) -> tuple[list[str], list[str]]:
        """SB-1013: the `jti`s and the series the revocation list names now: each entry until what it names has
        expired, with the leeway a receiver gives an expired authorization (P-01)."""

        def still(item: dict) -> bool:
            return item["until"] is None or now <= item["until"] + params.CLOCK_WINDOW_S

        jtis = [item["id"] for item in self._data["withdrawn"]["jtis"] if still(item)]
        series = [item["id"] for item in self._data["withdrawn"]["series"] if still(item)]
        return jtis, series
