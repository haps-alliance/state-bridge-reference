"""The check a receiver would make of what is in `out_dir`, made with the receiver's own code and no network.

A `Holdings` is built from the config: one state, this authority, the anchors and the CRLs given by the caller (this
tool makes neither), and the boundary-map files the config pins. `Trust` is offered the statement and the lists as a
receiver is offered a fetched copy; then each credential in the ledger that is neither expired nor withdrawn is
judged by `authz.evaluate`; a withdrawn one must be refused as `revoked`.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from .. import authz, jose, params, pki, trust
from ..state import Holdings, Profile, StateUnit
from .config import AuthorityConfig
from .ledger import Ledger

# Section 2: the message-signing extended key usage and the Doc 10169 device levels, lowest first.
PROFILE = Profile(
    "1.3.6.1.4.1.11243.20.1.1",
    (
        ("LowDevice", "1.3.27.16.1.1.0.2"),
        ("MediumDevice", "1.3.27.16.1.1.0.5"),
        ("MediumDeviceHardware", "1.3.27.16.1.1.0.8"),
    ),
)
FILES = {"authority-statement": "statement.jws", "data-clients": "clients.jws", "revocations": "revocations.jws"}


@dataclass(frozen=True)
class Finding:
    """What a receiver makes of one object: whether it counts, and why not."""

    subject: str
    counts: bool
    detail: str

    def line(self) -> str:
        return f"{self.subject}: {'counts' if self.counts else 'does not count'}: {self.detail}"


def _holdings(config: AuthorityConfig, now: int, anchors: Sequence[bytes], crls: Sequence[bytes]) -> Holdings:
    unit = StateUnit(config.state, (config.authority_id,), (), tuple(anchors), config.ca)
    return Holdings(
        now=now, profile=PROFILE, trust_anchors=tuple(anchors), states=(unit,), lists=(), crls=tuple(crls),
        boundary_maps={pin.version: pin.raw for pin in config.boundary_maps if pin.raw is not None},
        supported_versions=({"core": params.SPEC_CORE},), extra={},
    )  # fmt: skip


def _why(copy_reason: str | None, checked: pki.Checked | None) -> str:
    failures = sorted(checked.failures) if checked is not None else []
    words = [copy_reason] if copy_reason else []
    return ", ".join(words + [f"certificate check: {name}" for name in failures if name != copy_reason]) or "unknown"


def verify(
    config: AuthorityConfig, ledger: Ledger, now: int, anchors: Sequence[bytes] = (), crls: Sequence[bytes] = (),
) -> list[Finding]:  # fmt: skip
    """One finding per object in `out_dir`: the three lists, then each credential not yet expired."""
    receiver = trust.Trust(_holdings(config, now, anchors, crls))
    authority = config.authority_id
    findings: list[Finding] = []
    addresses = {
        "authority-statement": config.addresses.statement, "data-clients": config.addresses.client_list,
        "revocations": config.addresses.revocation_list,
    }  # fmt: skip
    for kind, name in FILES.items():
        path = Path(config.out_dir) / name
        if not path.is_file():
            findings.append(Finding(name, False, "the file is not in out_dir"))
            continue
        offered = receiver.offer(addresses[kind], authority, kind, path.read_text(encoding="utf-8"))
        if offered.outcome != "used":
            findings.append(Finding(name, False, _why(offered.reason, None)))
            continue
        findings.append(Finding(name, True, f"seq {offered.held.seq}"))  # type: ignore[union-attr]
    findings = _after_the_lists(config, receiver, findings, authority)
    return findings + _credentials(config, ledger, receiver, now)


def _after_the_lists(
    config: AuthorityConfig, receiver: trust.Trust, findings: list[Finding], authority: str
) -> list[Finding]:
    """A list counts only when the statement counts too (SB-0522), and each client the config lists must be listed."""
    out = []
    for finding in findings:
        if finding.counts and finding.subject != FILES["authority-statement"] and receiver.statement(authority) is None:
            finding = Finding(finding.subject, False, "the statement does not count")
        if finding.counts and finding.subject == FILES["data-clients"]:
            missing = [client.id for client in config.clients if not receiver.listings(client.id)]
            if missing:
                finding = Finding(finding.subject, False, f"not listed as a receiver reads it: {', '.join(missing)}")
            else:
                finding = Finding(finding.subject, True, f"{finding.detail}, {len(config.clients)} clients listed")
        out.append(finding)
    return out


def _credentials(config: AuthorityConfig, ledger: Ledger, receiver: trust.Trust, now: int) -> list[Finding]:
    found = []
    for item in ledger.issued():
        subject = f"credential {item.jti} (to {item.sub})"
        withdrawn = ledger.jti_withdrawn(item.jti) or ledger.series_withdrawn(item.series)
        if now > item.exp + params.CLOCK_WINDOW_S:
            found.append(Finding(subject, True, "expired, not checked"))
            continue
        # The subject's own certificate is not here; the chain check is run for the authorization itself.
        evaluated = authz.evaluate([item.jws], item.sub, (), receiver, {}, now)
        reason = evaluated.links[0].reason
        # READING R2-3: when the authorization passes everything that is its own, the check goes on to ask whether the
        # subject, as a client, is listed under a certificate; the tool has no certificate of the subject, so
        # `client-not-listed` (and `wrong-subject`, which cannot arise here) is not a failure of the credential.
        own = None if reason in (None, "client-not-listed", "wrong-subject") else reason
        if withdrawn:
            if own == "revoked":
                found.append(Finding(subject, True, "withdrawn, and a receiver refuses it: revoked"))
            else:
                found.append(Finding(subject, False, f"withdrawn, but a receiver does not refuse it as revoked ({own})"))
            continue
        if own is None:
            found.append(Finding(subject, True, f"valid until {item.exp}"))
            continue
        signer = pki.check(
            jose.parse(item.jws).x5c, receiver.authority_demands(config.authority_id) or pki.Demands("", ()),
            receiver.crls, receiver.holdings.profile, now,
        )  # fmt: skip
        found.append(Finding(subject, False, _why(own, signer)))
    return found
