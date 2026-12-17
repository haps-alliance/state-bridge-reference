"""What the data client shows, as plain JSON-able data (SB-0819 to SB-0822, SB-0830 to SB-0832, SB-1112 to SB-1116).

One picture from every OIS: each flight tagged with its OIS and its operator, its age and whether it is stale; the
cooperative zones; "no data from OIS Z since T"; the operators an OIS reports incomplete; what was retired and why;
and, for each OIS, the states whose credentials the client does not carry to it. A gap always shows as a gap.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from .. import payloads
from .reactions import Notes, log_time


@dataclass
class _Held:
    """What one OIS gave, kept at the last positions and the last cooperative zones."""

    flights: dict[str, tuple[payloads.Position, tuple[str, ...], float]] = field(default_factory=dict)
    areas: dict[str, tuple[payloads.CooperativeZone, bool, float]] = field(default_factory=dict)
    operators: dict[str, tuple[bool, int | None]] = field(default_factory=dict)  # operator -> complete, since
    answered_at: float | None = None  # the `iat` of the latest verified answer
    last_verified: float | None = None  # when the client verified it, its own clock
    regions: tuple[str, ...] = ()  # the regions the answer answers for (SB-0831)
    dropped: tuple[str, ...] = ()  # the regions it drops
    down: tuple[float, str | None] | None = None  # since when "no data", and the reason that came
    ended: str | None = None  # "lease-lapsed" or "revoked": a check-in that ended other than by a check-out
    check_in_operators: tuple[str, ...] = ()
    identified: dict[str, Mapping[str, object]] = field(default_factory=dict)
    warnings: tuple[Mapping[str, object], ...] = ()


class Picture:
    """The client's picture, one record per OIS."""

    def __init__(self, areas: object = None) -> None:
        self._ois: dict[str, _Held] = {}
        self._withheld: dict[str, list[dict[str, object]]] = {}
        self._retired: list[dict[str, object]] = []
        self._areas = areas  # the region the client asks about, for the "no data" warning
        self._alerted: set[tuple] = set()

    def _of(self, ois: str) -> _Held:
        return self._ois.setdefault(ois, _Held())

    # Taking an answer

    def answer(
        self,
        ois: str,
        now: float,
        answered_at: int,
        flights: Sequence[tuple[payloads.Position, tuple[str, ...]]],
        areas: Sequence[tuple[payloads.CooperativeZone, bool]],
        operators: Sequence[Mapping[str, object]],
        regions: Sequence[str] = (),
        dropped: Sequence[str] = (),
        warnings: Sequence[Mapping[str, object]] = (),
    ) -> Notes:
        """SB-0810, SB-1113, SB-1115: a verified answer is used at once, in place of the OIS's previous data. A flight
        or a cooperative zone it no longer returns is retired while its operator is reported complete, and kept,
        ageing, while it is not. The warning "no data since" is cleared (SB-0821)."""
        notes = Notes()
        held = self._of(ois)
        completeness = {entry["id"]: (bool(entry["complete"]), entry.get("since")) for entry in operators}
        returned = {position.flight for position, _tags in flights}
        for flight, (position, _tags, _at) in list(held.flights.items()):
            if flight not in returned and completeness.get(position.operator, (False, None))[0]:
                self._retire(held, "flight", flight, ois, now, "not-returned-while-complete", notes)  # SB-1115
        named = {area.area for area, _beyond in areas}
        for key, (area, _beyond, _at) in list(held.areas.items()):
            if key not in named and completeness.get(area.operator, (False, None))[0]:
                self._retire(held, "area", key, ois, now, "not-returned-while-complete", notes)  # SB-1113
        for position, tags in flights:
            held.flights[position.flight] = (position, tags, now)
        for area, beyond in areas:
            held.areas[area.area] = (area, beyond, now)
        held.operators = completeness  # type: ignore[assignment]
        held.answered_at, held.last_verified = answered_at, now
        held.regions, held.dropped, held.warnings = tuple(regions), tuple(dropped), tuple(warnings)
        held.down = None  # SB-0821
        held.ended = None
        for other, theirs in self._ois.items():  # SB-0832: two OISs' answers carry the same operator
            for operator in completeness:
                if other != ois and operator in theirs.operators and (operator, *sorted((ois, other))) not in self._alerted:
                    self._alerted.add((operator, *sorted((ois, other))))
                    notes.alert(now, "operator-claimed-twice", operator=operator, ois=ois, other=other)
        return notes

    def ids(self, ois: str) -> tuple[list[str], list[str]]:
        """The flights and the cooperative zones held from an OIS, by ID."""
        held = self._of(ois)
        return list(held.flights), list(held.areas)

    def identified(self, ois: str, results: Sequence[Mapping[str, object]]) -> None:
        """What an identification answer gave, by ID."""
        held = self._of(ois)
        for result in results:
            held.identified[str(result.get("flight_id", result.get("zone_id")))] = dict(result)

    def _retire(self, held: _Held, kind: str, key: str, ois: str, now: float, why: str, notes: Notes) -> None:
        """SB-1114, SB-1115, SB-1116: a flight or an area no longer shown, and logged that it was."""
        (held.flights if kind == "flight" else held.areas).pop(key, None)
        row = {"time": log_time(now), "event": "retired", "kind": kind, "id": key, "ois": ois, "why": why}
        self._retired.append(row)
        notes.rows.append(row)

    # What changes a check-in

    def renewed(self, ois: str, operators: Sequence[str], now: float) -> Notes:
        """SB-1114: a renewal without an operator retires what the client holds of it from that OIS."""
        notes = Notes()
        held = self._of(ois)
        held.check_in_operators = tuple(operators)
        held.ended = None
        for flight, (position, _tags, _at) in list(held.flights.items()):
            if position.operator not in operators:
                self._retire(held, "flight", flight, ois, now, "renewed-without-operator", notes)
        for key, (area, _beyond, _at) in list(held.areas.items()):
            if area.operator not in operators:
                self._retire(held, "area", key, ois, now, "renewed-without-operator", notes)
        held.operators = {op: v for op, v in held.operators.items() if op in operators}
        return notes

    def checked_out(self, ois: str, now: float) -> Notes:
        """SB-1114: a check-out retires every flight and area held from that OIS, and ends its warning."""
        notes = Notes()
        held = self._of(ois)
        for flight in list(held.flights):
            self._retire(held, "flight", flight, ois, now, "check-out", notes)
        for key in list(held.areas):
            self._retire(held, "area", key, ois, now, "check-out", notes)
        held.operators, held.down, held.ended, held.check_in_operators = {}, None, None, ()
        return notes

    def lease_ended(self, ois: str, since: float, why: str = "lease-lapsed") -> None:
        """SB-1116, SB-1016: a check-in that ends other than by a check-out keeps the flights at their last
        positions, each with its age, and shows "no data since"; they leave only by SB-1114 or SB-1115."""
        held = self._of(ois)
        held.ended = why
        if held.down is None:
            held.down = (held.last_verified if held.last_verified is not None else since, why)

    def set_down(self, ois: str, since: float, reason: str | None) -> None:
        """SB-0819: while an OIS counts as down: no data from it since T."""
        self._of(ois).down = (since, reason)

    def clear_down(self, ois: str) -> None:
        self._of(ois).down = None

    def withheld(self, ois: str, rows: Sequence[Mapping[str, object]]) -> None:
        """SB-0822: the states whose credentials are not carried to an OIS, and why."""
        self._withheld[ois] = [dict(row) for row in rows]

    # What is shown

    def snapshot(self, now: float) -> dict[str, object]:
        """The picture at one moment, as plain data."""
        # READING R1-9: a position is stale by the answer's time (SB-5601) while its OIS answers, and by the client's own
        # clock (SB-0820) once the OIS is down or its check-in has ended.
        flights, areas, warnings, status = [], [], [], {}
        for ois, held in sorted(self._ois.items()):
            reference = now if held.down is not None or held.answered_at is None else float(held.answered_at)
            for flight, (position, tags, at) in sorted(held.flights.items()):
                age = now - position.measured_at
                flights.append({
                    "flight": flight, "ois": ois, "operated_by": position.operator, "age_s": age,
                    "stale": reference - position.measured_at > position.freshness_s,
                    "measured_at": position.measured_at, "freshness_s": position.freshness_s,
                    "credentials": list(tags), "position": dict(position.payload),
                    "identification": held.identified.get(flight),
                    "simulated": position.simulated, "status": position.status,
                    **({"status_remark": position.remark} if position.remark is not None else {}),
                })  # fmt: skip
            for key, (area, beyond, at) in sorted(held.areas.items()):
                areas.append({"zone": key, "ois": ois, "operated_by": area.operator, "extends_beyond": beyond,
                              "simulated": area.simulated, "unverified": area.unverified(now),
                              "area_payload": dict(area.payload)})  # fmt: skip
            operators = sorted(held.check_in_operators or {op for op in held.operators})
            if held.down is not None:  # SB-0819, SB-1016
                since, reason = held.down
                # READING R1-13: "the region of that check-in" is the area the client asks about (its configured query).
                warnings.append({"code": "no-data", "ois": ois, "operators": operators, "since": int(since),
                                 "since_time": log_time(since), "reason": reason, "areas": self._areas})  # fmt: skip
            for operator, (complete, since) in sorted(held.operators.items()):
                if not complete:  # SB-1112
                    warnings.append({"code": "operator-incomplete", "ois": ois, "operated_by": operator, "since": since})
            status[ois] = {"down": held.down is not None, "ended": held.ended, "last_verified": held.last_verified,
                           "answered_at": held.answered_at, "regions": list(held.regions), "dropped": list(held.dropped)}  # fmt: skip
        warnings += self._region_conflicts()
        return {
            "time": int(now), "flights": flights, "cooperative_zones": areas, "warnings": warnings, "ois": status,
            "withheld": {ois: rows for ois, rows in sorted(self._withheld.items())}, "retired": list(self._retired),
        }  # fmt: skip

    def _region_conflicts(self) -> list[dict[str, object]]:
        """SB-0831: a region that one OIS answers for and another drops."""
        found = []
        for ois, held in self._ois.items():
            for region in held.dropped:
                answering = sorted(o for o, h in self._ois.items() if o != ois and region in h.regions)
                if answering:
                    found.append({"code": "region-conflict", "region": region, "dropped_by": ois, "answered_by": answering})
        return found
