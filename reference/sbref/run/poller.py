"""The data client's cycles: whom to ask, all at once, the give-up time, failed polls, endpoint rotation, down and
back-off, the reaction to each class of error, the identification query for new flights, and what to do with the
fault reports owed.

SB-0800 to SB-0836, SB-0916, SB-0918 to SB-0920, SB-0585, SB-1323, SB-0940, SB-1130, SB-1132. The core writes one
request (`build_area_query`, `build_id_query`) and checks one response (`check_area_answer`, `check_id_answer`);
this module decides which OIS to ask, when, at which endpoint, and what a failure changes. A pure step: `plan(now)`
returns the requests of a cycle, `apply(request, result, now)` takes one result and returns the notes and any
request that follows at once.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from .. import codes, jose, params, payloads
from ..client import answers, query as build
from ..client.state import ClientState
from ..http import HttpResponse
from .clock import Uniform
from .picture import Picture
from .reactions import Blocks, Notes, Outbox, retry_after
from .refresh import Refresher
from .transport import Failure

GIVE_UP_S = float(params.PARAMETERS["P-35"][0])  # P-35: one poll gives up after 5 s
DOWN_POLLS = int(params.PARAMETERS["P-36"][0])  # P-36: 3 failed polls in a row
DOWN_S = float(params.PARAMETERS["P-37"][0])  # P-37: or 30 s without a verified answer
BACKOFF_MAX_S = float(params.PARAMETERS["P-38"][0])  # P-38
FLOOR_S = float(params.POLL_FLOOR_S)  # P-32
IDENTIFY_AGAIN_S = float(params.PARAMETERS["P-31"][0]) * 3600  # P-31: ask again about a flight at most hourly
WINDOW_S = float(params.PARAMETERS["P-40"][0]) * 60  # P-40: ten minutes
FAILED_SHARE = float(params.PARAMETERS["P-39"][0]) / 100  # P-39: 1 poll in 4
AREA, ID = "area", "id"
_PATHS = {AREA: "/statebridge/v0/area-queries", ID: "/statebridge/v0/identification-queries"}


@dataclass(frozen=True)
class Request:
    """A request to post, to one endpoint of one OIS."""

    ois: str
    base: str  # the endpoint: the base the answer must come from (SB-0692)
    url: str
    message: str
    kind: str  # "area" or "id"
    cycle_id: str
    sent_at: float
    flights: tuple[str, ...] = ()  # an identification query: what it asks about
    areas: tuple[str, ...] = ()


@dataclass
class Poll:
    """What the client keeps of one OIS between polls."""

    endpoint: str | None = None  # the one that works, or is tried now (SB-0806)
    next_poll: float = 0.0  # no area query before it (SB-0825, SB-0826, SB-5603, SB-0816)
    hold_until: float = 0.0  # a Retry-After or a back-off: nothing of any kind before it
    last_query: float | None = None  # the last area query that reached the OIS (P-32)
    last_id_query: float | None = None
    fails: int = 0  # failed polls in a row (SB-0818)
    tried: set[str] = field(default_factory=set)  # the endpoints tried since the last verified answer
    first_poll: float | None = None
    last_verified: float | None = None
    down: bool = False
    since_down: int = 0  # n of SB-0826: failed polls since the OIS counted as down
    reason: dict[str, object] | None = None  # the reason of the last refusal (SB-0816)
    next_poll_s: float = 0.0  # what the OIS last suggested
    cycle_tried: dict[str, set[str]] = field(default_factory=dict)  # "cycle/kind" -> the endpoints tried in it
    next_id: float = 0.0  # no identification query before it


def carry(authorizations: Sequence[str], now: float, withheld: set[str]) -> list[str]:
    """SB-0142, SB-0406: every credential the client holds, less those whose authority's list does not allow the
    OIS, and, of each series, only the newest valid authorization; each delegation with its credential."""
    held = []
    for raw in authorizations:
        try:
            claims = jose.parse(raw).claims
        except jose.Malformed:
            continue
        if claims.get("nbf", 0) <= now <= claims.get("exp", 0):
            held.append((raw, claims))
    newest: dict[str, tuple[str, Mapping[str, object]]] = {}
    for raw, claims in held:
        series = claims.get("series")
        if series not in newest or claims["iat"] > newest[series][1]["iat"]:
            newest[series] = (raw, claims)
    credentials = [(raw, c) for raw, c in newest.values() if "parent" not in c and c["iss"] not in withheld]
    kept_series = {c.get("series") for _raw, c in credentials}
    delegations = [(raw, c) for raw, c in newest.values() if "parent" in c and c["parent"] in kept_series]
    order = {raw: i for i, (raw, _c) in enumerate(held)}
    return [raw for raw, _c in sorted(credentials + delegations, key=lambda pair: order[pair[0]])]


class Poller:
    """The data client's polling of every OIS it holds a check-in from."""

    def __init__(
        self,
        state: ClientState,
        query: Mapping[str, object],
        authorizations: Sequence[str],
        interval_s: float,
        uniform: Uniform,
        picture: Picture,
        blocks: Blocks,
        outbox: Outbox,
        refresher: Refresher | None = None,
    ) -> None:
        self._state = state
        self.query = dict(query)
        self.authorizations = tuple(authorizations)
        self.interval_s = interval_s
        self._uniform = uniform
        self.picture = picture
        self._blocks = blocks
        self._outbox = outbox
        self._refresher = refresher
        self.polls: dict[str, Poll] = {}
        self.withheld: dict[str, set[str]] = {}  # OIS -> the authorities whose credentials it is not sent
        self._lapsed: set[str] = set()
        self._ended: set[str] = set()  # check-outs: no alert for a lease that ends by one
        self._identified: dict[str, dict[str, float]] = {}  # OIS -> flight or area -> when an answer was held
        self._asking: dict[str, set[str]] = {}
        self._cycles: dict[str, dict[str, int]] = {}
        self._window: dict[str, deque[tuple[float, bool]]] = {}
        self._share_alerted: set[str] = set()

    def poll(self, ois: str) -> Poll:
        return self.polls.setdefault(ois, Poll())

    # What to ask

    def _lease_runs(self, ois: str, now: float) -> bool:
        """SB-0600, SB-0585: a check-in whose lease has not run out on the client's clock, with the leeway of P-01."""
        held = self._state.check_ins.get(ois)
        until = held[-1].lease_until if held else None
        return until is not None and now <= until + params.CLOCK_WINDOW_S

    def checked_out(self, ois: str) -> None:
        """SB-0579: the lease ended by a check-out: no alert of a lapse."""
        self._ended.add(ois)

    def ended_by_lists(self, ois: str, now: float, notes: Notes, why: str) -> None:
        """SB-0435, SB-1016: a check-in that no list allows any more, or whose certificate is revoked, ends: polling of
        that OIS stops, and the picture shows "no data since T" with the flights kept (SB-1116)."""
        self._ended.add(ois)
        self.picture.lease_ended(ois, self.t_of(ois), why)
        notes.alert(now, "check-in-ended", ois=ois, why=why)
        notes.row(now, "check-in-ended", ois=ois, why=why)

    def checked_in(self, ois: str) -> None:
        """A check-in after a check-out or a lapse: the OIS is polled again."""
        self._ended.discard(ois)
        self._lapsed.discard(ois)

    def _endpoint(self, ois: str) -> str | None:
        """SB-0601, SB-0806, SB-0583: the OIS's current endpoint: the one that works, else the first; an endpoint
        a renewal dropped is left at once."""
        endpoints = self._state.check_ins[ois][-1].endpoints
        poll = self.poll(ois)
        if poll.endpoint not in endpoints:
            poll.endpoint = endpoints[0] if endpoints else None
        return poll.endpoint

    def _next_endpoint(self, ois: str, current: str) -> str:
        endpoints = self._state.check_ins[ois][-1].endpoints
        index = endpoints.index(current) if current in endpoints else -1
        return endpoints[(index + 1) % len(endpoints)]  # SB-0806: in the check-in's order, wrapping round

    def _may_poll(self, ois: str, now: float) -> bool:
        poll = self.poll(ois)
        return now >= poll.hold_until

    def _credentials(self, ois: str, now: float) -> list[str]:
        return carry(self.authorizations, now, self.withheld.get(ois, set()))

    def _build(self, ois: str, endpoint: str, kind: str, now: float, cycle_id: str, flights=(), areas=()) -> Request | None:  # noqa: ANN001
        credentials = self._credentials(ois, now)
        if kind == AREA:
            message = build.build_area_query(self._state, ois, self.query, credentials, int(now), cycle_id)
        else:
            message = build.build_id_query(self._state, ois, list(flights), list(areas), credentials, int(now), cycle_id)
        key = ("query", ois, kind)
        if not self._blocks.lifted(key, now, message, new_credential=True):
            return None
        return Request(ois, endpoint, endpoint.rstrip("/") + _PATHS[kind], message, kind, cycle_id, now, tuple(flights), tuple(areas))

    def plan(self, now: float) -> tuple[list[Request], Notes]:
        """SB-0800, SB-0801, SB-0805: at the start of a cycle, every OIS whose lease is valid, except one waiting out a
        back-off, a `Retry-After`, its suggested next poll, or a refusal of class Stop or Fix; each its own request,
        with its own `jti` and signature, all of one cycle ID, to be sent at once."""
        notes = Notes()
        requests: list[Request] = []
        cycle_id = ""
        for ois in sorted(self._state.check_ins):
            if not self._state.check_ins[ois] or ois in self._ended:
                continue
            if not self._lease_runs(ois, now):
                self._lapse(ois, now, notes)
                continue
            self._lapsed.discard(ois)
            poll = self.poll(ois)
            if now < poll.next_poll or not self._may_poll(ois, now):
                continue
            if poll.last_query is not None and now < poll.last_query + FLOOR_S:  # P-32, SB-5603
                continue
            endpoint = self._endpoint(ois)
            if endpoint is None:
                continue
            cycle_id = cycle_id or self._state.new_id()  # SB-0603: one cycle ID for every request of the cycle
            try:
                request = self._build(ois, endpoint, AREA, now, cycle_id)
            except ValueError as exc:
                notes.row(now, "query-not-built", ois=ois, why=str(exc))
                notes.alert(now, "query-not-built", ois=ois, why=str(exc))
                continue
            if request is None:
                continue
            if poll.first_poll is None:
                poll.first_poll = now
            poll.cycle_tried.setdefault(f"{cycle_id}/{AREA}", set()).add(endpoint)
            requests.append(request)
        if requests:
            self._cycles[cycle_id] = {"total": len(requests), "ok": 0, "failed": 0, "ts": []}
        requests += self._plan_identification(now, notes)
        return requests, notes

    def _lapse(self, ois: str, now: float, notes: Notes) -> None:
        """SB-0585, SB-1116: a lease that runs out on the client's clock, with no renewal and no check-out, ends the
        check-in: the client stops polling the OIS, logs an alert, and keeps its flights at their last positions."""
        if ois in self._lapsed or ois in self._ended:
            return
        self._lapsed.add(ois)
        held = self._state.check_ins[ois][-1]
        self.picture.lease_ended(ois, self.t_of(ois))
        notes.alert(now, "lease-lapsed", ois=ois, lease_until=held.lease_until)
        notes.row(now, "lease-lapsed", ois=ois)

    def _plan_identification(self, now: float, notes: Notes) -> list[Request]:
        """SB-0747, SB-0709, SB-0708: after a verified area answer, ask about the flights and cooperative zones it
        returned that the client holds no identification for, or has not asked about for an hour; at most 500 IDs."""
        requests: list[Request] = []
        for ois in sorted(self._state.check_ins):
            poll = self.poll(ois)
            # READING R1-18: an identification query is held back by a back-off or a Retry-After, as any poll is (SB-0708),
            # not by the area query's own next poll; the first goes at the tick after the first area answer.
            if ois in self._ended or poll.last_verified is None or not self._lease_runs(ois, now) or not self._may_poll(ois, now):
                continue
            have_flights, have_areas = self.picture.ids(ois)
            if now < poll.next_id or (poll.last_id_query is not None and now < poll.last_id_query + FLOOR_S):
                continue
            asked = self._identified.setdefault(ois, {})
            pending = self._asking.setdefault(ois, set())
            wanted = [f for f in have_flights if f not in pending and now - asked.get(f, -IDENTIFY_AGAIN_S) >= IDENTIFY_AGAIN_S]
            areas = [a for a in have_areas if a not in pending and now - asked.get(a, -IDENTIFY_AGAIN_S) >= IDENTIFY_AGAIN_S]
            ids = (wanted + areas)[: params.MAX_IDS]
            if not ids:
                continue
            flights = tuple(f for f in ids if f in have_flights)
            zone_ids = tuple(a for a in ids if a in have_areas)
            endpoint = self._endpoint(ois)
            try:
                request = self._build(ois, endpoint, ID, now, self._state.new_id(), flights, zone_ids)  # type: ignore[arg-type]
            except ValueError as exc:
                notes.row(now, "query-not-built", ois=ois, why=str(exc))
                continue
            if request is not None:
                pending.update(ids)
                poll.cycle_tried.setdefault(f"{request.cycle_id}/{ID}", set()).add(endpoint)
                requests.append(request)
        return requests

    # What comes back

    def apply(self, request: Request, result: HttpResponse | Failure, now: float) -> tuple[Notes, list[Request]]:
        """Take the result of one request: a verified answer, or a failed poll (SB-0815). Returns the notes, and
        the request that follows at once at the next endpoint after a fast failure (SB-0806)."""
        notes = Notes()
        ois, poll = request.ois, self.poll(request.ois)
        base = {"cycle_id": request.cycle_id, "ois": ois, "endpoint": request.base, "kind": request.kind}
        if isinstance(result, Failure):
            notes.row(now, "poll-failed", failure=result.detail, fast=result.fast, request=request.message, **base)
            return notes, self._failed(request, now, {"failure": result.detail}, result.fast, None, notes)
        check = answers.check_area_answer if request.kind == AREA else answers.check_id_answer
        checked = check(self._state, request.message, result, request.base, int(now))
        for owed in ([checked.fault_report] if checked.fault_report is not None else []):
            self._outbox.add(owed)  # SB-0930, SB-0933: sent within the limit of one a minute
        for entry in checked.fetch:
            if self._refresher is not None:
                self._refresher.request_now(entry["issuer"], entry["list"])  # SB-5620
        for alert in checked.alerts:
            notes.alert(now, alert["code"], **{k: v for k, v in alert.items() if k != "code"})
        for anomaly in checked.anomalies:
            notes.row(now, "anomaly", **base, **anomaly)
        if checked.outcome == answers.ACCEPTED and checked.error is None:  # a verified 200
            notes.row(now, "poll-answered", status=result.status, answer=result.body.decode("utf-8", "replace"), request=request.message, **base)
            self._verified(request, result, checked, now, notes)
            return notes, []
        if checked.error is not None:
            error = checked.error
            reason = {"code": error["code"], "status": error["status"], "class": error["class"]}
            problem = error.get("problem")
            wait = retry_after(result, problem if isinstance(problem, Mapping) else None)
            notes.row(now, "poll-refused", request=request.message, response=result.body.decode("utf-8", "replace"), **reason, **base)
            self._pending_done(request)
            return notes, self._failed(request, now, reason, False, wait, notes, cls=error["class"])
        reason = {"discarded": checked.reason, "status": result.status}
        notes.row(now, "poll-discarded", reason=checked.reason, status=result.status, request=request.message, response=result.body.decode("utf-8", "replace"), **base)
        self._pending_done(request)
        return notes, self._failed(request, now, reason, False, None, notes)

    def _pending_done(self, request: Request) -> None:
        self._asking.get(request.ois, set()).difference_update(request.flights + request.areas)

    def _verified(self, request: Request, response: HttpResponse, checked, now: float, notes: Notes) -> None:  # noqa: ANN001
        """SB-0810, SB-0821, SB-0827: a verified 200 is used at once, and resets the failures and the back-off."""
        ois, poll = request.ois, self.poll(request.ois)
        was_down = poll.down
        poll.fails, poll.tried, poll.down, poll.since_down, poll.reason = 0, set(), False, 0, None  # SB-0827
        poll.last_verified = now
        poll.hold_until = 0.0
        self._blocks.clear(("query", ois, request.kind))
        poll.cycle_tried.pop(f"{request.cycle_id}/{request.kind}", None)
        claims = jose.parse(response.body.decode("ascii")).claims
        self._record_result(ois, now, True, notes)
        if request.kind == AREA:
            poll.last_query = request.sent_at
            poll.next_poll_s = float(claims.get("next_poll_s", 0))
            poll.next_poll = request.sent_at + max(self.interval_s, poll.next_poll_s, FLOOR_S)  # SB-5603, P-32
            regions = [r for chain in claims["area_applied"]["chains"] for r in chain["regions"]]
            self._cycle_done(request.cycle_id, True, now, notes, ois)
            notes.extend(self.picture.answer(
                ois, now, claims["iat"], checked.kept.flights, checked.kept.areas, claims["operators"],
                [_region(r) for r in regions], [_region(w["region"]) for w in checked.kept.dropped if "region" in w],
                checked.kept.warnings,
            ))  # fmt: skip
        else:
            poll.last_id_query = request.sent_at
            for entry in request.flights + request.areas:
                self._identified.setdefault(ois, {})[entry] = now
            self._pending_done(request)
            self.picture.identified(ois, checked.kept.results)
        if was_down:
            notes.row(now, "ois-back", ois=ois)

    def _failed(
        self, request: Request, now: float, reason: dict[str, object], fast: bool, wait: float | None,
        notes: Notes, cls: str | None = None,
    ) -> list[Request]:  # fmt: skip
        """SB-0806, SB-0815 to SB-0818, SB-0825 to SB-0826, SB-0916 to SB-0920: a failed request."""
        ois, poll = request.ois, self.poll(request.ois)
        # READING R1-6: the attempt at the next endpoint after a fast failure is not held by the floor of 5 s (P-32),
        # since SB-0806 says "at once"; after any failed request the same kind of request goes to the same endpoint
        # again only when section 8 lets the client poll that OIS again, each endpoint at most once per cycle and kind.
        poll.reason = reason
        poll.tried.add(request.base)
        endpoints = self._state.check_ins[ois][-1].endpoints
        poll.endpoint = self._next_endpoint(ois, request.base)  # SB-0806: rotate after each failed request
        if request.kind == AREA:
            poll.last_query = request.sent_at
        else:
            poll.last_id_query = request.sent_at
        if wait:
            poll.hold_until = max(poll.hold_until, now + wait)  # SB-0816: wait out any Retry-After
        if cls in (codes.FIX, codes.STOP):  # SB-0817, SB-0919, SB-0920
            notes.alert(now, "refusal", ois=ois, cls=cls, **reason)
            self._blocks.block(("query", ois, request.kind), cls, now, request.message)
        # SB-0708, SB-0806, SB-0815, SB-0818: every request that gets no verified answer, an area query or an
        # identification query, at any endpoint, counts as one failed poll when it fails.
        poll.fails += 1
        self._record_result(ois, now, False, notes)
        self._maybe_down(request, now, notes, endpoints)
        if poll.down:  # SB-0826: wait a random time before each poll of an OIS that is down
            # n counts the failed polls from the one at which the OIS came to count as down, that one included (the worked
            # example of section 8: down at the third poll, the next wait 10 to 20 s with N = 10 s).
            r = wait or 0.0
            n = poll.since_down
            low, high = max(self.interval_s, r), max(r, min(BACKOFF_MAX_S, self.interval_s * 2**n))
            later = request.sent_at + max(self._uniform(low, max(low, high)), FLOOR_S)
            poll.since_down += 1
        else:  # SB-0825: the normal cycle, until it is down
            later = max(request.sent_at + max(self.interval_s, FLOOR_S), poll.hold_until)
        if request.kind == AREA:
            poll.next_poll = later
        else:
            poll.next_id = later  # an identification query has its own timer (SB-0709)
        key = f"{request.cycle_id}/{request.kind}"
        tried = poll.cycle_tried.setdefault(key, set())
        if fast and poll.endpoint not in tried:  # SB-0806: at once, in the same cycle
            tried.add(poll.endpoint)
            try:
                again = self._build(ois, poll.endpoint, request.kind, now, request.cycle_id, request.flights, request.areas)
            except ValueError:
                again = None
            if again is not None:
                return [again]
        poll.cycle_tried.pop(key, None)
        if request.kind == ID:
            self._pending_done(request)
        else:
            self._cycle_done(request.cycle_id, False, now, notes, ois)
        return []

    def _maybe_down(self, request: Request, now: float, notes: Notes, endpoints: Sequence[str]) -> None:
        """SB-0818: down after 3 failed polls in a row or 30 s without a verified answer, whichever first, and
        never before every endpoint of the check-in has been tried once."""
        ois, poll = request.ois, self.poll(request.ois)
        # READING R1-7: "30 s without a verified answer" runs from the last verified answer, or from the first poll when
        # there never was one, and is judged when a failed poll is known.
        if poll.down:
            return
        reference = poll.last_verified if poll.last_verified is not None else poll.first_poll
        enough = poll.fails >= DOWN_POLLS or (reference is not None and now - reference >= DOWN_S)
        if enough and all(endpoint in poll.tried for endpoint in endpoints):
            poll.down, poll.since_down = True, 1
            since = self.t_of(ois)  # SB-0819
            reason = poll.reason.get("code") if poll.reason else None
            self.picture.set_down(ois, since, reason)  # SB-0819: T is the last verified answer
            notes.alert(now, "ois-down", ois=ois, since=int(since))
            notes.row(now, "ois-down", ois=ois, since=int(since))

    def t_of(self, ois: str) -> float:
        """SB-0819: T, the time at which the client received the last answer from the OIS that it verified, or, when it
        has verified none, the time at which it accepted the check-in it holds."""
        verified = self.poll(ois).last_verified
        if verified is not None:
            return verified
        return float(self._state.last_check_in.get(ois, 0))

    def _record_result(self, ois: str, now: float, ok: bool, notes: Notes) -> None:
        """SB-1130: an alert when more than 1 poll in 4 to an OIS fails over 10 minutes, even when it never counts
        as down."""
        window = self._window.setdefault(ois, deque())
        window.append((now, ok))
        while window and window[0][0] < now - WINDOW_S:
            window.popleft()
        failed = sum(1 for _t, good in window if not good)
        if len(window) >= 4 and failed / len(window) > FAILED_SHARE:
            if ois not in self._share_alerted:
                self._share_alerted.add(ois)
                notes.alert(now, "polls-failing", ois=ois, failed=failed, polls=len(window))
        else:
            self._share_alerted.discard(ois)

    def _cycle_done(self, cycle_id: str, ok: bool, now: float, notes: Notes, ois: str = "") -> None:
        """SB-1132: when every OIS polled in a cycle fails and at least 2 were polled, one alert, besides each
        operator's warning."""
        cycle = self._cycles.get(cycle_id)
        if cycle is None:
            return
        cycle["ok" if ok else "failed"] += 1
        if not ok:
            cycle["ts"].append(self.t_of(ois))
        if cycle["ok"] + cycle["failed"] < cycle["total"]:
            return
        del self._cycles[cycle_id]
        if cycle["total"] >= 2 and cycle["ok"] == 0:
            notes.alert(now, "no-data", since=int(max(cycle["ts"])))  # SB-1132: the latest of the OISs' T


def _region(reference: object) -> str:
    """A region reference as the code of its region (decision 0068: only the adapter reads it)."""
    return payloads.region_code(reference)
