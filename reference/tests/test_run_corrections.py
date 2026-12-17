"""The corrections of the review of R1: the n of the back-off, T of "no data since", and the re-check of the check-ins
held when a list or a CRL changes (SB-0819, SB-0826, SB-1132, SB-0434, SB-0435, SB-1016, SB-1116)."""

from datetime import datetime, timezone

from conftest import VECTORS
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from run_support import NOW, OIS, OIS_HOST, make_world
from test_run_poller import add_other_ois

LOW = lambda low, high: low  # noqa: E731
HIGH = lambda low, high: high  # noqa: E731
CLIENTS_URL = "https://state-a.example.test/clients.jws"
STATEMENT_URL = "https://state-a.example.test/statement.jws"
TRIAL_CRL_URL = "http://pki.example.test/trial-ca.crl"
AREA = f"{OIS_HOST}/statebridge/v0/area-queries"


def list_bytes(name: str) -> bytes:
    return (VECTORS / "fixtures/lists" / f"{name}.jws").read_bytes()


def checked_in(tmp_path, **kw):  # noqa: ANN003, ANN201
    world = make_world(tmp_path, **kw)
    world.ois.tick(NOW)
    return world


def at(world, seconds: float):  # noqa: ANN201
    world.clock.t = NOW + seconds
    return world.client.tick(world.clock.now())


def posts(world) -> list[float]:
    return [sent.at - NOW for sent in world.net.posts(AREA)]


def test_sb_0826_first_wait_after_down_follows_the_worked_example(tmp_path) -> None:
    """N = 10 s: down at the third failed poll, so its next poll waits 10 to 20 s; after one more failure, 10 to 40 s."""
    (tmp_path / "low").mkdir()
    (tmp_path / "high").mkdir()
    low, high = checked_in(tmp_path / "low", uniform=LOW), checked_in(tmp_path / "high", uniform=HIGH)
    for world in (low, high):
        world.net.down.add(OIS_HOST)
        for second in range(0, 121):
            at(world, second)
    assert posts(low)[:5] == [0, 10, 20, 30, 40]  # 10 s after the third failed poll, then 10 s after the fourth
    assert posts(high)[:5] == [0, 10, 20, 40, 80]  # 20 s after the third failed poll, then 40 s after the fourth


def test_sb_0819_t_is_the_check_in_when_no_answer_was_verified(tmp_path) -> None:
    world = checked_in(tmp_path)
    world.net.down.add(OIS_HOST)  # it never answers: the first poll comes 100 s after the check-in
    for second in (100, 110, 120):
        at(world, second)
    warning = [w for w in world.client.picture.snapshot(world.clock.now())["warnings"] if w["code"] == "no-data"][0]
    assert warning["since"] == NOW  # the time at which the client accepted the check-in it holds, not the first poll


def test_sb_1132_t_is_the_latest_of_the_oiss_times(tmp_path) -> None:
    world = checked_in(tmp_path)
    add_other_ois(world)
    world.client.state.last_check_in["urn:sb:test:ois-y"] = NOW + 50  # its check-in was accepted later
    world.net.down |= {OIS_HOST, "ois-y.example.test"}
    alerts = [a for a in at(world, 100).alerts if a["code"] == "no-data"]
    assert [a["since"] for a in alerts] == [NOW + 50]  # the latest of NOW and NOW + 50


def served_blocking_list(world) -> None:
    world.net.gets[CLIENTS_URL] = list_bytes("authority-a-clients-14")  # it requires a compliance certificate


def test_sb_0435_check_in_ends_when_every_list_blocks_the_ois(tmp_path) -> None:
    world = checked_in(tmp_path)
    at(world, 0)
    assert world.client.state.check_ins[OIS][-1].lease_until > NOW + 3600
    served_blocking_list(world)
    notes = at(world, 3600)
    assert world.client.state.check_ins[OIS][-1].lease_until < NOW + 3600  # ended at once
    assert [a["why"] for a in notes.alerts if a["code"] == "check-in-ended"] == ["no-list-allows"]


def test_sb_0435_polling_stops_and_no_data_is_shown(tmp_path) -> None:
    world = checked_in(tmp_path)
    at(world, 0)
    held = {f["flight"] for f in world.client.picture.snapshot(NOW)["flights"]}
    served_blocking_list(world)
    at(world, 3600)
    before = len(posts(world))
    for second in range(3610, 3700, 10):
        at(world, second)
    assert len(posts(world)) == before  # it stops polling that OIS
    shown = world.client.picture.snapshot(world.clock.now())
    warning = [w for w in shown["warnings"] if w["code"] == "no-data"]
    assert len(warning) == 1 and warning[0]["ois"] == OIS and warning[0]["since"] == NOW and warning[0]["operators"]
    assert {f["flight"] for f in shown["flights"]} == held and held  # kept at their last positions, ageing (SB-1116)
    assert shown["ois"][OIS]["ended"] == "no-list-allows" and not shown["retired"]


def test_sb_0434_a_new_list_copy_triggers_the_re_check(tmp_path) -> None:
    world = checked_in(tmp_path)
    at(world, 0)
    world.net.gets[STATEMENT_URL] = list_bytes("state-a-statement-8")  # a new copy of a statement, harmless
    notes = at(world, 3600)
    rows = [r for r in notes.rows if r["event"] == "check-in-rechecked"]
    assert [(r["ois"], r["allowed"]) for r in rows] == [(OIS, True)]  # checked again, at the refresh, and still allowed
    assert not [a for a in notes.alerts if a["code"] == "check-in-ended"]


def revoking_crl(serial: int) -> bytes:
    pki = VECTORS / "pki"
    ca = x509.load_pem_x509_certificate((pki / "TEST-ONLY-trial-ca.cert.pem").read_bytes())
    key = serialization.load_pem_private_key((pki / "TEST-ONLY-trial-ca.key.pem").read_bytes(), None)
    when = datetime.fromtimestamp(NOW, timezone.utc)
    entry = x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(when).build()
    crl = (
        x509.CertificateRevocationListBuilder().issuer_name(ca.subject).last_update(when)
        .next_update(datetime.fromtimestamp(NOW + 86400, timezone.utc))
        .add_extension(x509.CRLNumber(9999), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), critical=False)
        .add_revoked_certificate(entry).sign(key, hashes.SHA256())
    )  # fmt: skip
    return crl.public_bytes(serialization.Encoding.DER)


def test_sb_1016_a_revoked_ois_certificate_ends_its_check_in(tmp_path) -> None:
    world = checked_in(tmp_path)
    at(world, 0)
    world.net.gets[TRIAL_CRL_URL] = revoking_crl(401)  # the certificate of OIS X is serial 401
    notes = at(world, 3600)
    assert [a["why"] for a in notes.alerts if a["code"] == "check-in-ended"] == ["no-list-allows"]
    assert world.client.picture.snapshot(world.clock.now())["ois"][OIS]["ended"]
