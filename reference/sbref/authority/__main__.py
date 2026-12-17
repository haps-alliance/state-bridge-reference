"""`python -m sbref.authority COMMAND --config FILE`: the state authority's tool.

Commands:

  publish     sign the statement, the data-client list and the revocation list again, each with the next `seq`,
              into `out_dir` as statement.jws, clients.jws and revocations.jws, ready to be served as static
              files; this is what a scheduled job runs
  credential  issue a credential, or reissue one in a series (--series); written to out_dir/credentials/<jti>.jws
              and printed
  withdraw    withdraw a credential (--jti) or a series (--series) and publish the revocation list at once
  verify      judge what is in out_dir as a receiver would, with the receiver's own code and no network; needs
              the anchors (--anchor FILE) and the CRLs (--crl FILE, repeated) of the authority's PKI
  show        the ledger in brief

The tool signs with the key file the config names. It never creates, prints, logs or copies a key, and it makes no
certificate and no CRL. The time is the system clock, or `--now SECONDS`; every new UUID comes from `uuid.uuid4()`, here.
"""

from __future__ import annotations

import argparse
import sys
import time
import uuid
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import TextIO

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from .. import jose, payloads
from . import issue, verify
from .config import AuthorityConfig, ConfigError, ConfiguredSigner, load_signer, read_config
from .ledger import KINDS, Issued, Ledger, LedgerError

_DAY_S = 86400
_STATEMENT, _CLIENTS, _REVOCATIONS = KINDS


def _parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", required=True, metavar="FILE", help="the authority's JSON config")
    common.add_argument("--now", type=int, metavar="SECONDS", help="the time, in seconds since 1970 UTC (for tests)")
    parser = argparse.ArgumentParser(
        prog="python -m sbref.authority", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("publish", parents=[common], help="sign the three lists again, each with the next seq")
    credential = commands.add_parser("credential", parents=[common], help="issue or reissue a credential")
    credential.add_argument("--sub", required=True, metavar="ID", help="the subject's participant ID")
    credential.add_argument("--regions", nargs="*", default=[], metavar="REGION", help="the regions granted")
    credential.add_argument("--polygon", action="append", default=[], metavar="FILE", help="a polygon, as JSON; repeatable")
    credential.add_argument("--scopes", nargs="+", required=True, metavar="SCOPE", help="positions, identification")
    credential.add_argument("--days", type=int, required=True, metavar="N", help="valid for N days from now")
    credential.add_argument("--delegable", action="store_true", help="the subject may delegate (default: not)")
    credential.add_argument("--retention", required=True, metavar="REF", help="a reference to the retention rule")
    credential.add_argument("--series", metavar="UUID", help="reissue in this series, with a new jti")
    credential.add_argument("--use", metavar="TEXT", help="the use the data is for")
    withdraw = commands.add_parser("withdraw", parents=[common], help="withdraw a jti or a series, and publish at once")
    which = withdraw.add_mutually_exclusive_group(required=True)
    which.add_argument("--jti", metavar="UUID")
    which.add_argument("--series", metavar="UUID")
    check = commands.add_parser("verify", parents=[common], help="judge out_dir as a receiver would")
    check.add_argument("--anchor", action="append", default=[], metavar="FILE", help="a trust anchor, PEM; repeatable")
    check.add_argument("--crl", action="append", default=[], metavar="FILE", help="a CRL, PEM; repeatable")
    commands.add_parser("show", parents=[common], help="the ledger in brief")
    return parser


def _write(path: Path, text: str) -> None:
    """Write a file in one step: a temporary file beside it, then put in place."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(text + "\n", encoding="utf-8")
    temporary.replace(path)


def _publish_list(
    kind: str, name: str, config: AuthorityConfig, signer: ConfiguredSigner, ledger: Ledger, now: int, out: TextIO
) -> str:  # fmt: skip
    seq = ledger.next_seq(kind, config.first_seq)
    last = ledger.last_seq(kind)
    if kind == _STATEMENT:
        signed = issue.statement(config, signer, now, seq, last)
    elif kind == _CLIENTS:
        signed = issue.client_list(config, signer, now, seq, last)
    else:
        jtis, series = ledger.listed(now)
        signed = issue.revocation_list(config, signer, now, seq, last, jtis, series)
    ledger.record_list(kind, seq, signed)
    print(f"{name}: seq {seq}", file=out)
    return signed


def _publish(config: AuthorityConfig, signer: ConfiguredSigner, ledger: Ledger, now: int, kinds: Sequence[str], out: TextIO) -> None:
    files = {_STATEMENT: "statement.jws", _CLIENTS: "clients.jws", _REVOCATIONS: "revocations.jws"}
    signed = {kind: _publish_list(kind, files[kind], config, signer, ledger, now, out) for kind in kinds}
    ledger.save(config.ledger_file)  # the ledger first: a seq spent and not served is harmless, a seq reused is not
    for kind, text in signed.items():
        _write(config.out_dir / files[kind], text)


def _credential(args: argparse.Namespace, config: AuthorityConfig, signer: ConfiguredSigner, ledger: Ledger, now: int,
                new_id: Callable[[], str], out: TextIO) -> None:  # fmt: skip
    polygons = []
    for name in args.polygon:
        polygons.append(jose.load_json(Path(name).read_bytes()))
    series = args.series if args.series is not None else new_id()
    jti = new_id()
    signed = issue.credential(
        config, signer, now, sub=args.sub, jti=jti, series=series, regions=args.regions, polygons=polygons,
        scopes=args.scopes, exp=now + args.days * _DAY_S, delegable=args.delegable, retention=args.retention,
        use=args.use, withdrawn_series=ledger.withdrawn_series(),
    )  # fmt: skip
    exp = jose.parse(signed).claims["exp"]
    ledger.record_credential(Issued(jti, series, args.sub, exp, signed))
    ledger.save(config.ledger_file)
    _write(config.out_dir / "credentials" / f"{jti}.jws", signed)
    print(signed, file=out)


def _withdraw(args: argparse.Namespace, config: AuthorityConfig, signer: ConfiguredSigner, ledger: Ledger, now: int,
              out: TextIO, err: TextIO) -> None:  # fmt: skip
    if args.jti is not None:
        known = any(item.jti == args.jti for item in ledger.issued())
        ledger.withdraw_jti(args.jti)
        named = args.jti
    else:
        known = any(item.series == args.series for item in ledger.issued())
        ledger.withdraw_series(args.series)
        named = args.series
    if not known:
        print(f"note: {named} was not issued by this ledger; its entry is kept until the config says otherwise", file=err)
    _publish(config, signer, ledger, now, (_REVOCATIONS,), out)  # SB-0333, SB-1010: at once, with a higher seq


def _der_of(path: str, loader: Callable[[bytes], object]) -> bytes:
    return loader(Path(path).read_bytes()).public_bytes(serialization.Encoding.DER)  # type: ignore[attr-defined]


def _verify(args: argparse.Namespace, config: AuthorityConfig, ledger: Ledger, now: int, out: TextIO) -> int:
    anchors = [_der_of(path, x509.load_pem_x509_certificate) for path in args.anchor]
    crls = [_der_of(path, x509.load_pem_x509_crl) for path in args.crl]
    findings = verify.verify(config, ledger, now, anchors, crls)
    for finding in findings:
        print(finding.line(), file=out)
    return 0 if all(finding.counts for finding in findings) else 1


def _show(config: AuthorityConfig, ledger: Ledger, out: TextIO) -> None:
    for kind in KINDS:
        print(f"{kind}: last seq {ledger.last_seq(kind)}, versions kept {sorted(ledger.versions(kind))}", file=out)
    for item in ledger.issued():
        print(f"credential {item.jti} series {item.series} to {item.sub} expires {item.exp}", file=out)
    for what, withdrawn in ledger.withdrawals():
        until = "for good" if withdrawn.until is None else f"until {withdrawn.until}"
        print(f"withdrawn {what} {withdrawn.id} {until}", file=out)


def run(argv: Sequence[str], *, clock: Callable[[], int], new_id: Callable[[], str], out: TextIO, err: TextIO) -> int:
    """The command line, with the clock and the source of UUIDs given: 0 done, 1 `verify` found something that does
    not count, 2 refused or wrongly used."""
    try:
        args = _parser().parse_args(list(argv))
    except SystemExit as stop:
        return int(stop.code or 0)
    now = args.now if args.now is not None else clock()
    try:
        config = read_config(Path(args.config))
        ledger = Ledger.load(config.ledger_file)
        if args.command == "show":
            _show(config, ledger, out)
        elif args.command == "verify":
            return _verify(args, config, ledger, now, out)
        else:
            signer = load_signer(config, new_id)
            if args.command == "publish":
                _publish(config, signer, ledger, now, KINDS, out)
            elif args.command == "credential":
                _credential(args, config, signer, ledger, now, new_id, out)
            else:
                _withdraw(args, config, signer, ledger, now, out, err)
    except (ConfigError, LedgerError, ValueError, OSError, payloads.PayloadError) as exc:
        print(f"refused: {exc}", file=err)
        return 2
    return 0


def main() -> None:
    sys.exit(run(sys.argv[1:], clock=lambda: int(time.time()), new_id=lambda: str(uuid.uuid4()), out=sys.stdout, err=sys.stderr))


if __name__ == "__main__":
    main()
