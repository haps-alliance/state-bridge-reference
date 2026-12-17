"""The hourly refresh of what a participant fetches: statements, lists, CRLs and boundary-map files, each source at
its own random offset within the hour (SB-0260 to SB-0268, SB-0510 to SB-0538).

A pure planner: `due(now)` says which sources to fetch, `apply(source, result, now)` takes what came back, the offers
going through `Trust.offer`, `Trust.offer_map` and `CrlStore.offer`. Alerts come back as data.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
from dataclasses import dataclass

from cryptography import x509

from .. import params
from ..trust import Trust
from .clock import Uniform
from .config import StateConfig, read_crl
from .reactions import Notes
from .store import Store
from .transport import Failure

HOUR_S = float(params.PARAMETERS["P-06"][0]) * 3600  # P-06
_LIST, _CRL, _MAP = "list", "crl", "map"
_STATEMENT, _CLIENTS, _ENTITY_CLIENTS, _REVOCATIONS = "authority-statement", "data-clients", "entity-clients", "revocations"


@dataclass(frozen=True)
class Source:
    """One thing fetched every hour."""

    key: str
    kind: str  # "list", "crl" or "map"
    url: str
    issuer: str | None = None  # a list: the issuer it is fetched as
    list_kind: str | None = None
    listed_by: str | None = None  # an entity's or a tester's list: the authority whose list or statement files it
    version: str | None = None  # a boundary-map file


def _list_key(issuer: str, kind: str) -> str:
    return f"{issuer}|{kind}"


class Refresher:
    """The sources a participant fetches, when each is due, and what becomes of each fetch."""

    def __init__(
        self,
        trust: Trust,
        states: tuple[StateConfig, ...],
        configured: Mapping[str, str],
        store: Store,
        uniform: Uniform,
        started: float,
        crl_addresses: tuple[str, ...] = (),
    ) -> None:
        self._trust = trust
        self._states = states
        self._configured = dict(configured)
        self._store = store
        self._uniform = uniform
        self._crl_urls: set[str] = set(crl_addresses)
        for url in store.get("refresh", "crl-urls", []):  # type: ignore[union-attr]
            self._crl_urls.add(url)
        known = store.get("refresh", "started")
        self.started: float = float(known) if known is not None else started  # type: ignore[arg-type]
        if known is None:
            store.put("refresh", "started", self.started)
        self.list_applied_at: float | None = None  # the latest time a list or statement fetch was applied
        self.changed = False  # SB-0434: a new copy of a list or a new CRL was taken since the caller last looked
        self._forced: set[str] = set()
        self._alerted: set[tuple] = set()

    # What is fetched

    def learn(self, x5c: tuple[bytes, ...]) -> None:
        """SB-0260: the address of a CA's CRL is in the certificates that CA issued: each certificate of a chain a
        participant sees names where its issuer's CRL is."""
        # READING R1-2: SB-0260 says "from the address in that CA's certificates"; read as the CRL distribution point
        # of every certificate a chain seen carries (own chain, anchors, list signers, check-in signers), as it names
        # where the CRL of the CA that issued it is; the config may add addresses.
        for der in x5c:
            try:
                points = x509.load_der_x509_certificate(der).extensions.get_extension_for_class(
                    x509.CRLDistributionPoints
                )
            except (x509.ExtensionNotFound, ValueError):
                continue
            for point in points.value:
                for name in point.full_name or ():
                    if isinstance(name, x509.UniformResourceIdentifier) and name.value not in self._crl_urls:
                        self._crl_urls.add(name.value)
                        self._store.put("refresh", "crl-urls", sorted(self._crl_urls))

    def _statement_sources(self) -> list[Source]:
        # READING R1-14: SB-0205 gives one statement address for each state; it is read as that of its first authority.
        found = []
        for state in self._states:
            authority = state.authorities[0]
            found.append(Source(_list_key(authority, _STATEMENT), _LIST, state.statement, authority, _STATEMENT))
        return found

    def _listed_sources(self) -> list[Source]:
        """SB-0511, SB-0512: from each statement held, its data-client list and revocation list; from each
        data-client list, each entity's revocation list and client list; from the statement, each tester's."""
        # READING R1-1: a data client and an OIS fetch the same set (SB-0511 names the OIS's, SB-0512 the client's, a
        # subset: a client fetches the client list of an entity that names it, and an OIS those of every entity).
        found: list[Source] = []
        for state in self._states:
            for authority in state.authorities:
                statement = self._trust.held(authority, _STATEMENT)
                if statement is None:
                    continue
                claims = statement.claims
                for member, kind in (("client_list", _CLIENTS), ("revocation_list", _REVOCATIONS)):
                    if isinstance(claims.get(member), str):
                        found.append(Source(_list_key(authority, kind), _LIST, claims[member], authority, kind))
                for tester in claims.get("testers", ()):  # type: ignore[attr-defined]
                    if isinstance(tester.get("revocation_list"), str):
                        found.append(
                            Source(_list_key(tester["id"], _REVOCATIONS), _LIST, tester["revocation_list"],
                                   tester["id"], _REVOCATIONS, authority)
                        )  # fmt: skip
                clients = self._trust.held(authority, _CLIENTS)
                for entity in (clients.claims.get("entities", ()) if clients is not None else ()):  # type: ignore[attr-defined]
                    if isinstance(entity.get("revocation_list"), str):
                        found.append(
                            Source(_list_key(entity["id"], _REVOCATIONS), _LIST, entity["revocation_list"],
                                   entity["id"], _REVOCATIONS, authority)
                        )  # fmt: skip
                    if isinstance(entity.get("client_list"), str):
                        found.append(
                            Source(_list_key(entity["id"], _ENTITY_CLIENTS), _LIST, entity["client_list"],
                                   entity["id"], _ENTITY_CLIENTS, authority)
                        )  # fmt: skip
        return found

    def _map_sources(self) -> list[Source]:
        """SB-0513: a boundary-map file is fetched only when a statement pins a version at a SHA-256 configured and
        no file is held for it."""
        found = []
        for state in self._states:
            for authority in state.authorities:
                statement = self._trust.held(authority, _STATEMENT)
                for pin in (statement.claims.get("boundary_maps", ()) if statement is not None else ()):  # type: ignore[attr-defined]
                    version = pin.get("version")
                    if self._configured.get(version) == pin.get("sha256") and self._trust.file(version) is None:
                        found.append(Source(f"map|{version}", _MAP, pin["url"], version=version))
        return found

    def sources(self) -> list[Source]:
        """Every source now: lists and statements, boundary-map files, CRLs."""
        found = self._statement_sources() + self._listed_sources() + self._map_sources()
        found += [Source(f"crl|{url}", _CRL, url) for url in sorted(self._crl_urls)]
        return list({source.key: source for source in found}.values())

    # When

    def _record(self, source: Source) -> dict[str, object]:
        held = self._store.get("refresh", source.key)
        if held is None:
            held = {"offset": self._uniform(0.0, HOUR_S), "next": None}  # SB-0260, SB-0511: its own random offset
            self._store.put("refresh", source.key, held)
        return held  # type: ignore[return-value]

    def _next(self, source: Source, record: dict[str, object]) -> float:
        if record["next"] is not None:
            return float(record["next"])  # type: ignore[arg-type]
        nothing_held = source.kind == _LIST and self._trust.held(source.issuer, source.list_kind) is None  # type: ignore[arg-type]
        if nothing_held:  # READING R1-3: a list of which nothing is held is fetched at once, not at its offset
            return self.started
        return self.started + float(record["offset"])  # type: ignore[arg-type]

    def due(self, now: float) -> list[Source]:
        """The sources whose turn has come, or that a newer list named at once (SB-5620)."""
        found = []
        for source in self.sources():
            record = self._record(source)
            if source.key in self._forced or self._next(source, record) <= now:
                found.append(source)
        return found

    def request_now(self, issuer: str, kind: str) -> None:
        """SB-0515, SB-5620: fetch this list at once, since an answer named a newer copy than the one held."""
        self._forced.add(_list_key(issuer, kind))

    def refreshed_since(self, since: float, now: float) -> bool:
        """SB-0919, SB-0920: a list refresh has been applied after `since`, or an hour has passed (the hourly turn
        of every source has come round). READING R1-4: "the next hourly refresh" is the next fetch of any list."""
        applied = self.list_applied_at is not None and self.list_applied_at > since
        return applied or now >= since + HOUR_S

    # What comes of a fetch

    def _scheduled(self, source: Source, record: dict[str, object], now: float) -> None:
        due = self._next(source, record)
        record["next"] = due + HOUR_S if due + HOUR_S > now else now + HOUR_S  # one hour apart, in lockstep
        self._store.put("refresh", source.key, record)
        self._forced.discard(source.key)

    def apply(self, source: Source, result: bytes | Failure, now: float) -> Notes:
        """Take what a fetch brought: offered to the trust the participant holds, kept in the store when taken."""
        notes = Notes()
        record = self._record(source)
        self._scheduled(source, record, now)
        self._trust.set_time(int(now))
        if source.kind == _LIST:
            self.list_applied_at = now
            self._apply_list(source, result, now, notes)
        elif source.kind == _CRL:
            self._apply_crl(source, result, now, notes)
        else:
            self._apply_map(source, result, now, notes)
        return notes

    def _apply_list(self, source: Source, result: bytes | Failure, now: float, notes: Notes) -> None:
        body = None if isinstance(result, Failure) else result.decode("utf-8", "replace").strip()
        offered = self._trust.offer(source.url, source.issuer, source.list_kind, body, source.listed_by)  # type: ignore[arg-type]
        detail = {"url": source.url, "issuer": source.issuer, "list": source.list_kind}
        if isinstance(result, Failure):
            detail["failure"] = result.detail
        if offered.alert is not None:
            notes.alert(now, offered.alert["code"], **{k: v for k, v in offered.alert.items() if k != "code"})
        if offered.outcome == "used":
            self.changed = True
            held = offered.held
            self._store.put("lists", _list_key(source.issuer, source.list_kind), {"raw": held.raw, "fetched_at": held.fetched_at})  # type: ignore[arg-type, union-attr]
        notes.row(now, "list-fetched", outcome=offered.outcome, reason=offered.reason, **detail)

    def _apply_crl(self, source: Source, result: bytes | Failure, now: float, notes: Notes) -> None:
        if isinstance(result, Failure):  # SB-0262: the last good CRL is kept
            notes.row(now, "crl-fetched", outcome="failed", url=source.url, failure=result.detail)
            return
        try:
            der = read_crl(result)
            taken = self._trust.crls.offer(der)
        except ValueError:
            taken = False
        if taken:
            self.changed = True
            self._store.put("crls", source.url, {"der": base64.b64encode(der).decode("ascii"), "fetched_at": now})
        notes.row(now, "crl-fetched", outcome="taken" if taken else "not-taken", url=source.url)

    def _apply_map(self, source: Source, result: bytes | Failure, now: float, notes: Notes) -> None:
        if isinstance(result, Failure):
            notes.row(now, "map-fetched", outcome="failed", url=source.url, failure=result.detail)
            return
        offered = self._trust.offer_map(source.url, result)
        if offered.outcome == "used":
            self._store.put("maps", source.version, base64.b64encode(result).decode("ascii"))  # type: ignore[arg-type]
        if offered.alert is not None:
            notes.alert(now, offered.alert["code"], **{k: v for k, v in offered.alert.items() if k != "code"})
        notes.row(now, "map-fetched", outcome=offered.outcome, reason=offered.reason, url=source.url)

    # What is watched

    def watch(self, now: float) -> Notes:
        """SB-0530, SB-0264: an alert, once, when a list's next update has passed with no new copy, and when a CA's
        last good CRL is more than 24 h (P-08) past its next update."""
        notes = Notes()
        for source in self.sources():
            if source.kind != _LIST:
                continue
            held = self._trust.held(source.issuer, source.list_kind)  # type: ignore[arg-type]
            update = held.claims.get("next_update") if held is not None else None
            marker = ("list", source.issuer, source.list_kind, held.seq if held else None)
            if isinstance(update, int) and now > update and marker not in self._alerted:
                self._alerted.add(marker)
                notes.alert(now, "list-next-update-passed", issuer=source.issuer, list=source.list_kind, seq=held.seq, next_update=update)  # type: ignore[union-attr]
        for crl in self._trust.crls.held():
            next_update = crl.next_update_utc
            if next_update is None:
                continue
            marker = ("crl", crl.issuer.public_bytes(), next_update.timestamp())
            if now > next_update.timestamp() + params.CRL_GRACE_S and marker not in self._alerted:
                self._alerted.add(marker)
                notes.alert(now, "crl-past-grace", issuer=crl.issuer.rfc4514_string(), next_update=int(next_update.timestamp()))
        return notes
