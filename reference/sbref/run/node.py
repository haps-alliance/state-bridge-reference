"""`OisNode` and `ClientNode`: the state built from the config and the store, `tick(now)` that runs what is due
(refresh, duty or cycle) and returns the alerts and the log rows, and `handle(request, now)` for what arrives.

A tick plans under the node's lock, does its input and output with the lock released, and takes the results under
the lock again; so a server thread can answer while the tick waits for a peer, and two nodes in one process never
wait for each other.
"""

from __future__ import annotations

import base64
import dataclasses
import json
import math
import threading
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from .. import faults, jose, params, pki
from ..client import ClientState, HeldCheckIn, check_in as client_check_in, policy, steps
from ..ois.errors import Refused
from ..relied import Consulted
from ..http import JOSE, PROBLEM_JSON, HttpRequest, HttpResponse
from ..ois import Fleet, OisState, area_query, id_query
from ..state import HeldFile
from ..trust import Trust
from . import config as cfg
from .clock import Uniform
from .ois_duty import OisDuty
from .picture import Picture
from .poller import GIVE_UP_S, Poller
from .reactions import Blocks, Notes, Outbox
from .refresh import Refresher
from .store import Store
from .transport import Failure, Transport

FETCH_TIMEOUT_S = 10.0
POST_TIMEOUT_S = 10.0
_OIS_ROUTES = {
    "/statebridge/v0/area-queries": ("POST", params.QUERY_BODY_BYTES),
    "/statebridge/v0/identification-queries": ("POST", params.QUERY_BODY_BYTES),
    "/statebridge/v0/fault-reports": ("POST", params.SMALL_BODY_BYTES),
    "/statebridge/v0/status": ("GET", 0),  # SB-0123
}
_CLIENT_ROUTES = {
    "/statebridge/v0/check-ins": ("POST", params.SMALL_BODY_BYTES),  # SB-0573
    "/statebridge/v0/fault-reports": ("POST", params.SMALL_BODY_BYTES),  # SB-0932
}


class Rate:
    """The per-address rate limit, outside the protocol (SB-0552, SB-0626): at most `requests` in `window_s`."""

    def __init__(self, requests: int, window_s: float) -> None:
        self._requests, self._window = requests, window_s
        self._seen: dict[str, deque[float]] = {}

    def hit(self, address: str, now: float) -> int:
        """Count a request; the seconds until the address is under the limit again, 0 when it is under it."""
        times = self._seen.setdefault(address, deque())
        while times and times[0] <= now - self._window:
            times.popleft()
        if len(times) >= self._requests:
            return max(1, math.ceil(times[0] + self._window - now))
        times.append(now)
        return 0


@dataclass(frozen=True)
class Held:
    """What a node holds, for `--check` and for a person: anchors, lists, CRLs, its own certificate."""

    anchors: int
    lists: tuple[Mapping[str, object], ...]
    crls: tuple[Mapping[str, object], ...]
    own_certificate: tuple[bool, tuple[str, ...]]  # SB-0271: whether it passes, and what fails


def _problem(status: int, title: str) -> HttpResponse:
    body = json.dumps({"type": "about:blank", "title": title, "status": status}, separators=(",", ":")).encode()
    return HttpResponse(status, {}, PROBLEM_JSON, body)


class _Node:
    """What both nodes share: the trust built from the config and the store, the refresh, the blocks, the outbox."""

    role = ""

    def __init__(
        self,
        config: cfg.Config,
        transport: Transport,
        store: Store,
        uniform: Uniform,
        new_id: Callable[[], str],
        now: float,
        parallel: bool = False,
    ) -> None:
        self.config, self.transport, self.store, self.new_id = config, transport, store, new_id
        self.parallel = parallel
        self.lock = threading.RLock()
        self.key, self.x5c = cfg.own_key(config)
        crls = [base64.b64decode(value["der"]) for _key, value in store.items("crls")]  # type: ignore[index]
        files = {key: base64.b64decode(value) for key, value in store.items("maps")}  # type: ignore[arg-type]
        holdings, hashes = cfg.holdings_of(config, int(now), crls, files)
        copies = [HeldFile(v["raw"], v["fetched_at"]) for _k, v in store.items("lists")]  # type: ignore[index]
        self.trust = Trust(holdings, copies, hashes)  # SB-0534: the fetch times come back with the copies
        self.refresher = Refresher(self.trust, config.states, hashes, store, uniform, now, config.crl_addresses)
        self.refresher.learn(self.x5c)
        for anchor in holdings.trust_anchors:
            self.refresher.learn((anchor,))
        for _key, value in store.items("lists"):
            self.refresher.learn(jose.parse(value["raw"]).x5c)  # type: ignore[index]
        self.blocks = Blocks(self.refresher.refreshed_since)
        self.outbox = Outbox()
        self.rate = Rate(config.rate.requests, config.rate.window_s)
        self._pending = Notes()

    # What it holds

    def held(self, now: float) -> Held:
        """SB-0271: what the node holds, and the certificate check of its own certificate, run before it signs."""
        holdings = self.trust.holdings
        demands = pki.Demands(issuer=self.config.own_id, anchors=pki.anchors_for_participant(holdings, self.config.own_id))
        checked = pki.check(self.x5c, demands, self.trust.crls, holdings.profile, int(now))
        lists = tuple(
            {"issuer": c.issuer, "list": c.kind, "seq": c.seq, "fetched_at": c.fetched_at}
            for _key, c in sorted(self.trust._copies.items())  # noqa: SLF001 - the node's own trust
        )
        crls = tuple(
            {"issuer": crl.issuer.rfc4514_string(), "next_update": int(crl.next_update_utc.timestamp()) if crl.next_update_utc else None}
            for crl in self.trust.crls.held()
        )
        return Held(len(holdings.trust_anchors), lists, crls, (checked.ok, tuple(sorted(checked.failures))))

    # What comes in and what goes out

    def _record(self, notes: Notes) -> Notes:
        """Keep the rows and the alerts in the store's logs (SB-0698, SB-0835), and give them back."""
        for row in notes.rows:
            self.store.append("log", row)
        for alert in notes.alerts:
            self.store.append("alerts", alert)
        return notes

    def _take(self) -> Notes:
        taken, self._pending = self._pending, Notes()
        return taken

    def _fetch(self, now: float) -> Notes:
        """The sources due, fetched with the lock released, then applied."""
        notes = Notes()
        with self.lock:
            due = self.refresher.due(now)
        results = [(source, self.transport.get(source.url, FETCH_TIMEOUT_S)) for source in due]
        with self.lock:
            for source, result in results:
                notes.extend(self.refresher.apply(source, result, now))
                if source.kind == "list" and not isinstance(result, Failure):
                    held = self.trust.held(source.issuer, source.list_kind)  # type: ignore[arg-type]
                    if held is not None:
                        self.refresher.learn(jose.parse(held.raw).x5c)
            notes.extend(self.refresher.watch(now))
            if self.refresher.changed:
                self.refresher.changed = False
                notes.extend(self._after_refresh(now))
        return notes

    def _after_refresh(self, now: float) -> Notes:
        """SB-0434: what a node does when a new copy of a list or a CRL was taken (the client re-checks its check-ins)."""
        return Notes()

    def _send_reports(self, now: float) -> Notes:
        """The fault reports owed, one a minute to any one receiver (SB-0933)."""
        notes = Notes()
        with self.lock:
            owed = self.outbox.due(now)
        sent = [(report, self.transport.post(report.to, report.report.encode("ascii"), JOSE, POST_TIMEOUT_S)) for report in owed]
        with self.lock:
            for report, result in sent:
                notes.extend(self.outbox.sent(report, result, now))
        return notes


class OisNode(_Node):
    """A runnable OIS: it checks in with the data clients the lists name, and answers their queries."""

    role = "ois"
    routes = _OIS_ROUTES

    def __init__(self, config, transport, store, uniform, new_id, now, parallel=False):  # noqa: ANN001, ANN204
        super().__init__(config, transport, store, uniform, new_id, now, parallel)
        self._fleet_mtime: float | None = None
        first = store.get("first_verified", "all", {"first": {}, "until": {}})
        self.state = OisState(
            own_id=config.own_id,
            key=self.key,
            x5c=self.x5c,
            trust=self.trust,
            fleet=Fleet((), (), ()),
            receipts={},
            replay={},
            last_accepted={},
            over_limit=lambda address: 0,
            first_verified=dict(first["first"]),  # type: ignore[index]  # SB-1025: the record survives a restart
            supported_versions=config.supported_versions,
            new_id=new_id,
            first_verified_until=dict(first["until"]),  # type: ignore[index]
        )
        self._reload_fleet()
        certificates = tuple(path.read_text(encoding="utf-8").strip() for path in config.compliance)
        self.duty = OisDuty(self.state, config.endpoints, config.contacts, certificates, store, self.blocks, self.outbox)

    def _reload_fleet(self) -> None:
        """The fleet file is read again when it changes: the integration point for a real operator."""
        path = self.config.fleet_file
        if path is None or not path.is_file():
            return
        stamp = path.stat().st_mtime_ns
        if stamp != self._fleet_mtime:
            self._fleet_mtime = stamp
            self.state.fleet = cfg.read_fleet(path)

    def handle(self, request: HttpRequest, now: float) -> HttpResponse:
        """A request that reaches the OIS: an area query, an identification query, a fault report, or its status."""
        path = request.path
        with self.lock:
            self.trust.set_time(int(now))
            wait = self.rate.hit(request.remote_address, now)
            self.state.over_limit = lambda _address: wait
            if path.endswith("/statebridge/v0/status") and request.method == "GET":
                body = json.dumps({"versions": list(self.config.supported_versions), "time": int(now), "up": True}).encode()
                return HttpResponse(200, {}, "application/json", body)
            if request.method != "POST":
                return _problem(405, "Method not allowed")
            if path.endswith("/statebridge/v0/area-queries"):
                handled = area_query(self.state, request, int(now))
            elif path.endswith("/statebridge/v0/identification-queries"):
                handled = id_query(self.state, request, int(now))
            elif path.endswith("/statebridge/v0/fault-reports"):
                handled = faults.fault_report(self.state, request, int(now))
            else:
                return _problem(404, "Not found")
            self._after(handled, path, now)
            return handled.response

    def _after(self, handled, path: str, now: float) -> None:  # noqa: ANN001
        """What a handled request leaves: its row, its alerts, and the record of first verification (SB-1025)."""
        self._pending.rows.append({"event": "request", "path": path, **dict(handled.row)})
        for alert in handled.alerts:
            self._pending.alert(now, alert["code"], **{k: v for k, v in alert.items() if k != "code"})
        self.store.put("first_verified", "all", {"first": self.state.first_verified, "until": self.state.first_verified_until})

    def tick(self, now: float) -> Notes:
        """Refresh what is due, check in, retry, renew or check out as the duty says, send the reports owed."""
        notes = Notes()
        with self.lock:
            self.trust.set_time(int(now))
            self._reload_fleet()
        notes.extend(self._fetch(now))
        with self.lock:
            sends, planned = self.duty.plan(now)
            notes.extend(planned)
        results = [(send, self.transport.post(send.url, send.message.encode("ascii"), JOSE, POST_TIMEOUT_S)) for send in sends]
        with self.lock:
            for send, result in results:
                notes.extend(self.duty.apply(send, result, now))
        notes.extend(self._send_reports(now))
        with self.lock:
            notes.extend(self._take())
        return self._record(notes)


class ClientNode(_Node):
    """A runnable data client: it takes check-ins, polls every OIS it holds one from, and keeps one picture."""

    role = "client"
    routes = _CLIENT_ROUTES

    def __init__(self, config, transport, store, uniform, new_id, now, parallel=False):  # noqa: ANN001, ANN204
        super().__init__(config, transport, store, uniform, new_id, now, parallel)
        resolves = getattr(transport, "resolves_badly", None)
        self.state = ClientState(
            own_id=config.own_id,
            key=self.key,
            x5c=self.x5c,
            trust=self.trust,
            manifest=config.manifest,
            supported_versions=config.supported_versions,
            replay={},
            last_check_in={},
            check_ins={},
            over_limit=lambda address: 0,
            resolves_badly=resolves if resolves is not None else (lambda endpoint: False),  # SB-5502
            new_id=new_id,
        )
        self.picture = Picture(config.query.get("areas"))
        authorizations = cfg.read_authorizations(config.authorizations_dir) if config.authorizations_dir else ()
        self.poller = Poller(
            self.state, config.query, authorizations, config.interval_s, uniform, self.picture, self.blocks, self.outbox, self.refresher
        )
        self._executor = ThreadPoolExecutor(max_workers=16) if parallel else None
        self._shown: str | None = None
        self._restore(now)

    # Durable check-ins (SB-0570, SB-0572)

    def _restore(self, now: float) -> None:
        """SB-0570: resume from the check-ins in the store; with none, an alert for the staff."""
        for ois, value in self.store.items("checkins"):
            held: list[HeldCheckIn] = []
            for item in value["items"]:  # type: ignore[index]
                if item.get("ended"):
                    held[:] = [_ended(one, item["at"] - params.CLOCK_WINDOW_S - 1) for one in held]
                    self.poller._ended.add(ois)  # noqa: SLF001
                    continue
                claims = jose.parse(item["raw"]).claims
                if claims.get("check_out") is True:
                    held[:] = [_ended(one, item["at"]) for one in held]
                    continue
                self.poller._ended.discard(ois)  # noqa: SLF001 - a check-in accepted after an end
                held.append(HeldCheckIn(
                    endpoints=tuple(claims["endpoints"]), operators=tuple(o["id"] for o in claims["operators"]),
                    lease_until=claims["lease_until"], raw=item["raw"], receipt=item["receipt"],
                    versions=tuple(claims["versions"]), certificate=jose.sha256_b64url(jose.parse(item["raw"]).x5c[0]),
                ))  # fmt: skip
            if held:
                held[-1] = _with_last_used(held[-1], value.get("last_used"))  # type: ignore[union-attr]
                self.state.check_ins[ois] = held
                self.state.last_check_in[ois] = int(value["items"][-1]["at"])  # type: ignore[index]
                self.picture.renewed(ois, held[-1].operators, now)
                if ois in self.poller._ended:  # noqa: SLF001
                    self.picture.lease_ended(ois, float(self.state.last_check_in[ois]), "no-list-allows")
        if not self.state.check_ins:
            # READING R1-17: SB-0570's alert is raised at every start with no check-in held, the first ever included.
            self._pending.alert(now, "restart-without-check-ins")

    def _after_refresh(self, now: float) -> Notes:
        """SB-0434, SB-0435, SB-1016: a new copy of a list, or a new CRL, drops what was cached and the check-ins held
        are checked again, with the test the check-in itself ran; one that no list naming the client allows any more
        ends at once.
        READING R1-19: any new copy of any list, or any new CRL, triggers the re-check: a superset of SB-0434's cases."""
        notes = Notes()
        trust = self.trust.at(int(now))
        for ois, held in sorted(self.state.check_ins.items()):
            latest = held[-1] if held else None
            if (latest is None or latest.raw is None or ois in self.poller._ended  # noqa: SLF001
                    or latest.lease_until is None or latest.lease_until + params.CLOCK_WINDOW_S < now):  # fmt: skip
                continue
            signed = jose.parse(latest.raw)
            claims = signed.claims
            found = steps.CheckIn(
                latest.raw, signed, ois, claims["jti"], False, claims["lease_until"], tuple(claims["endpoints"]),
                tuple(claims["operators"]), tuple(claims.get("credentials", ())),
            )  # fmt: skip
            listings = trust.listings(self.config.own_id)
            try:
                passed = steps.certificate(trust, found, listings)
                refusal = policy.refusal(policy.verdicts(trust, found, listings, passed, Consulted()))
            except Refused:
                refusal = True
            notes.row(now, "check-in-rechecked", ois=ois, allowed=refusal is None)
            if refusal is not None:
                self.state.check_ins[ois] = [_ended(one, now - params.CLOCK_WINDOW_S - 1) for one in held]
                self._persist_end(ois, now)
                self.poller.ended_by_lists(ois, now, notes, "no-list-allows")
        return notes

    def _persist_end(self, ois: str, now: float) -> None:
        value = self.store.get("checkins", ois, {"items": [], "last_used": None})
        value["items"].append({"raw": None, "receipt": None, "at": now, "ended": True})  # type: ignore[index]
        self.store.put("checkins", ois, value)

    def _persist(self, ois: str, raw: str, receipt: str, now: float) -> None:
        value = self.store.get("checkins", ois, {"items": [], "last_used": None})
        value["items"].append({"raw": raw, "receipt": receipt, "at": now})  # type: ignore[index]
        self.store.put("checkins", ois, value)

    def _withheld(self, row: Mapping[str, object], now: float) -> list[dict[str, object]]:
        """SB-0822: the states whose credentials are not carried to the OIS, and why."""
        issuers = {listing.source.issuer: listing.authority for listing in self.trust.at(int(now)).listings(self.config.own_id)}
        states = {authority: code for code, authority in self.trust.authorities()}
        found = []
        for entry in row.get("not_allowed", ()):  # type: ignore[attr-defined]
            authority = issuers.get(entry["issuer"], entry["issuer"])
            found.append({"state": states.get(authority), "authority": authority, "why": entry["why"]})
        return found

    # What comes in

    def handle(self, request: HttpRequest, now: float) -> HttpResponse:
        """A request that reaches the client: a check-in or a check-out, or a fault report."""
        path = request.path
        with self.lock:
            self.trust.set_time(int(now))
            wait = self.rate.hit(request.remote_address, now)
            self.state.over_limit = lambda _address: wait
            if request.method != "POST":
                return _problem(405, "Method not allowed")
            if path.endswith("/statebridge/v0/check-ins"):
                return self._check_in(request, now)
            if path.endswith("/statebridge/v0/fault-reports"):
                handled = faults.fault_report(self.state, request, int(now))
                self._pending.rows.append({"event": "request", "path": path, **dict(handled.row)})
                for alert in handled.alerts:
                    self._pending.alert(now, alert["code"], **{k: v for k, v in alert.items() if k != "code"})
                return handled.response
            return _problem(404, "Not found")

    def _check_in(self, request: HttpRequest, now: float) -> HttpResponse:
        handled = client_check_in(self.state, request, int(now))
        row = dict(handled.row)
        self._pending.rows.append({"event": "check-in", **row})
        for alert in handled.alerts:
            self._pending.alert(now, alert["code"], **{k: v for k, v in alert.items() if k != "code"})
        for owed in handled.fault_reports:
            self.outbox.add(owed)  # SB-0940: as soon as the limit of one a minute allows
        if handled.response.status != 200:
            return handled.response
        claims = jose.parse(request.body.decode("ascii")).claims
        ois = claims["iss"]
        self._persist(ois, request.body.decode("ascii"), handled.response.body.decode("ascii"), now)
        try:
            self.refresher.learn(jose.parse(request.body.decode("ascii")).x5c)
        except jose.Malformed:
            pass
        if claims.get("check_out") is True:  # SB-0579, SB-1114
            self.poller.checked_out(ois)
            self._pending.extend(self.picture.checked_out(ois, now))
        else:
            self.poller.checked_in(ois)
            operators = tuple(operator["id"] for operator in claims["operators"])
            self._pending.extend(self.picture.renewed(ois, operators, now))  # SB-1114
            withheld = self._withheld(row, now)
            self.picture.withheld(ois, withheld)
            self.poller.withheld[ois] = {entry["authority"] for entry in withheld if entry["why"]}
        return handled.response

    # Over time

    def tick(self, now: float) -> Notes:
        """Refresh what is due, run the cycle, follow a fast failure at once, send the fault reports owed."""
        notes = Notes()
        with self.lock:
            self.trust.set_time(int(now))
        notes.extend(self._fetch(now))
        if self.config.authorizations_dir is not None:  # a credential reissued in its series is read at the next tick
            self.poller.authorizations = cfg.read_authorizations(self.config.authorizations_dir)
        with self.lock:
            requests, planned = self.poller.plan(now)
            notes.extend(planned)
        while requests:
            results = self._post_all(requests)
            requests = []
            with self.lock:
                for request, result in results:
                    done, followed = self.poller.apply(request, result, now)
                    notes.extend(done)
                    requests += followed
                    held = self.state.check_ins.get(request.ois)
                    if held:
                        self.store_last_used(request.ois, held[-1].last_used)
        notes.extend(self._send_reports(now))
        with self.lock:
            notes.extend(self._take())
        return self._record(notes)

    def store_last_used(self, ois: str, last_used: str | None) -> None:
        value = self.store.get("checkins", ois)
        if isinstance(value, dict) and value.get("last_used") != last_used:
            value["last_used"] = last_used  # type: ignore[index]
            self.store.put("checkins", ois, value)

    def _post_all(self, requests: Sequence) -> list[tuple]:
        """SB-0805: all of a cycle's requests at once, each given up after 5 s."""
        def one(request):  # noqa: ANN001, ANN202
            return request, self.transport.post(request.url, request.message.encode("ascii"), JOSE, GIVE_UP_S)

        if self._executor is None:
            return [one(request) for request in requests]
        return list(self._executor.map(one, requests))

    def picture_json(self, now: float) -> tuple[str, bool]:
        """The picture at this moment as JSON, and whether it has changed since the last call."""
        with self.lock:
            snapshot = self.picture.snapshot(now)
        stable = json.dumps({k: _strip(v) for k, v in snapshot.items() if k != "time"}, sort_keys=True)
        changed = stable != self._shown
        self._shown = stable
        return json.dumps(snapshot, sort_keys=True), changed


def _strip(value: object) -> object:
    """A snapshot without the ages, which change every second."""
    if isinstance(value, dict):
        return {k: _strip(v) for k, v in value.items() if k != "age_s"}
    if isinstance(value, list):
        return [_strip(item) for item in value]
    return value


def _ended(held: HeldCheckIn, at: float) -> HeldCheckIn:
    until = at if held.lease_until is None else min(at, held.lease_until)
    return dataclasses.replace(held, lease_until=int(until))


def _with_last_used(held: HeldCheckIn, last_used: str | None) -> HeldCheckIn:
    return dataclasses.replace(held, last_used=last_used)

