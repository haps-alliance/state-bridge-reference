"""What the authority remembers: the versions of its lists, its credentials and its withdrawals."""

import json

import pytest
from authority_support import T0, command, read_jws, write_config
from test_authority_cli import CREDENTIAL, ENTITY, config_path, issued, out_dir, published  # noqa: F401

from sbref import jose, params
from sbref.authority.config import read_config
from sbref.authority.ledger import Issued, Ledger, LedgerError

DAY = 86400


def revocations(config_path) -> dict:
    return jose.parse(read_jws(out_dir(config_path) / "revocations.jws")).claims


def test_sb_1204_every_version_kept(config_path) -> None:
    for step in range(3):
        published(config_path, T0 + step * 3600)
    ledger = Ledger.load(read_config(config_path).ledger_file)
    for kind in ("authority-statement", "data-clients", "revocations"):
        assert sorted(ledger.versions(kind)) == [1, 2, 3]
        for seq in (1, 2, 3):
            claims = jose.parse(ledger.version(kind, seq)).claims
            assert (claims["list"], claims["seq"], claims["iat"]) == (kind, seq, T0 + (seq - 1) * 3600)
    assert ledger.version("revocations", 4) is None


def test_sb_1013_entry_kept_until_expiry(config_path) -> None:
    published(config_path)
    claims = jose.parse(issued(config_path, ENTITY, "--delegable")).claims
    assert command(config_path, "withdraw", "--jti", claims["jti"], now=T0 + 60)[0] == 0
    exp = claims["exp"]
    for now, listed in ((exp - 1, True), (exp, True), (exp + params.CLOCK_WINDOW_S, True), (exp + params.CLOCK_WINDOW_S + 1, False)):
        published(config_path, now)
        assert (claims["jti"] in revocations(config_path)["jtis"]) is listed, now


def test_sb_1013_a_withdrawn_series_stays_listed_until_its_last_credential_expires(config_path) -> None:
    published(config_path)
    first = jose.parse(issued(config_path, ENTITY, "--delegable")).claims
    later = jose.parse(issued(config_path, ENTITY, "--delegable", "--series", first["series"], now=T0 + 5 * DAY)).claims
    command(config_path, "withdraw", "--series", first["series"], now=T0 + 5 * DAY + 1)
    published(config_path, first["exp"] + 100)  # the first has expired, the reissue has not
    assert revocations(config_path)["series"] == [first["series"]]
    published(config_path, later["exp"] + 100)
    assert revocations(config_path)["series"] == []


def test_sb_1013_what_the_ledger_never_issued_is_listed_for_good(config_path) -> None:
    published(config_path)
    code, _out, err = command(config_path, "withdraw", "--jti", "11111111-1111-4111-8111-111111111111", now=T0 + 1)
    assert code == 0 and "was not issued by this ledger" in err
    published(config_path, T0 + 100 * 365 * DAY)
    assert revocations(config_path)["jtis"] == ["11111111-1111-4111-8111-111111111111"]


def test_sb_1014_withdrawn_series_not_reused(config_path) -> None:
    published(config_path)
    series = jose.parse(issued(config_path, ENTITY, "--delegable")).claims["series"]
    command(config_path, "withdraw", "--series", series, now=T0 + 10)
    attempt = ["credential", "--sub", ENTITY, *CREDENTIAL[1:], "--delegable", "--series", series]
    code, _out, err = command(config_path, *attempt, now=T0 + 20)
    assert code == 2 and "SB-1014" in err
    # nor once its entry is no longer listed: the withdrawal stays on record
    published(config_path, T0 + 100 * DAY)
    assert series not in revocations(config_path)["series"]
    code, _out, err = command(config_path, *attempt, now=T0 + 100 * DAY)
    assert code == 2 and "SB-1014" in err
    assert len(Ledger.load(read_config(config_path).ledger_file).issued()) == 1


def test_a_jti_withdrawn_leaves_its_series_open_to_a_new_credential(config_path) -> None:
    published(config_path)
    first = jose.parse(issued(config_path, ENTITY, "--delegable")).claims
    command(config_path, "withdraw", "--jti", first["jti"], now=T0 + 10)
    again = jose.parse(issued(config_path, ENTITY, "--delegable", "--series", first["series"], now=T0 + 20)).claims
    assert again["series"] == first["series"] and again["jti"] != first["jti"]


def test_sb_0302_a_jti_is_new_at_each_issue() -> None:
    ledger = Ledger()
    item = Issued("a", "s", "urn:sb:test:entity-e", 10, "jws")
    ledger.record_credential(item)
    with pytest.raises(LedgerError, match="SB-0302"):
        ledger.record_credential(item)


def test_sb_0525_a_seq_is_never_recorded_twice_or_lower() -> None:
    ledger = Ledger()
    ledger.record_list("data-clients", 5, "x")
    for seq in (5, 4):
        with pytest.raises(LedgerError, match="SB-0525"):
            ledger.record_list("data-clients", seq, "y")
    assert ledger.next_seq("data-clients", 1) == 6 and ledger.next_seq("revocations", 9) == 9


def test_the_ledger_is_written_in_one_step_and_read_back(tmp_path) -> None:
    path = tmp_path / "deep" / "ledger.json"
    ledger = Ledger()
    ledger.record_list("revocations", 3, "jws")
    ledger.withdraw_series("s")
    ledger.save(path)
    assert [p.name for p in path.parent.iterdir()] == ["ledger.json"]  # no temporary file left behind
    again = Ledger.load(path)
    assert again.last_seq("revocations") == 3 and again.series_withdrawn("s") and not again.series_withdrawn("t")
    path.write_text("[]", encoding="utf-8")
    with pytest.raises(LedgerError):
        Ledger.load(path)
    assert Ledger.load(tmp_path / "none.json").last_seq("revocations") is None


def test_the_first_seq_of_a_list_is_the_config_s_first_seq(tmp_path) -> None:
    path = write_config(tmp_path, first_seq=40)
    assert command(path, "publish")[0] == 0
    ledger = Ledger.load(read_config(path).ledger_file)
    assert [ledger.last_seq(kind) for kind in ("authority-statement", "data-clients", "revocations")] == [40, 40, 40]
    assert json.loads(read_config(path).ledger_file.read_text())["seq"]["revocations"] == 40
