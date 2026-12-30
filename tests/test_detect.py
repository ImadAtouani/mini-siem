import contextlib
import io
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from minisiem import detect as dt
from minisiem.__main__ import main
from minisiem.events import Event
from minisiem.tracker import CLEANUP_EVERY, source_key

START = datetime(2026, 12, 29, 2, 0, tzinfo=timezone.utc)
ATTACKER = "203.0.113.7"


def ssh(seconds, action="login_failed", ip=ATTACKER, user="root", method="password", count=1):
    return Event(START + timedelta(seconds=seconds), "ssh", action, ip, user=user, method=method, count=count)


class BruteForceTest(unittest.TestCase):
    def test_threshold(self):
        self.assertEqual(dt.detect(ssh(i) for i in range(9)), [])
        incident, = dt.detect(ssh(i) for i in range(10))
        self.assertEqual((incident.rule, incident.severity, incident.source, incident.failures),
                         ("brute_force", "high", ATTACKER, 10))
        self.assertEqual((incident.first, incident.last), (START, START + timedelta(seconds=9)))

    def test_repeated_lines_count_every_attempt(self):
        incident, = dt.detect([ssh(0, count=4), ssh(1, count=6)])
        self.assertEqual(incident.accounts, {"root": 10})

    def test_sliding_window(self):
        self.assertEqual(dt.detect(ssh(i * 67) for i in range(50)), [])       # 9 essais par fenêtre
        self.assertEqual(len(dt.detect(ssh(i * 66) for i in range(50))), 1)   # 10 essais par fenêtre

    def test_one_alert_per_attack(self):
        events = [ssh(i * 30) for i in range(400)] + [ssh(12_000 + 3600 + i) for i in range(10)]
        first, second = dt.detect(events)
        self.assertEqual((first.failures, second.failures), (400, 10))

    def test_sources_are_separate(self):
        events = [ssh(i, ip=f"203.0.113.{i % 5}") for i in range(45)]
        self.assertEqual(dt.detect(events), [])

    def test_ordinary_users_are_not_accused(self):
        for method in dt.NOT_GUESSES:
            self.assertEqual(dt.detect(ssh(i, method=method) for i in range(50)), [])
        self.assertEqual(dt.detect(ssh(i, action="invalid_user", method="") for i in range(50)), [])
        web = [Event(START, "web", "request", ATTACKER, status=404)] * 50
        self.assertEqual(dt.detect(web), [])

    def test_success_during_the_attack_is_critical(self):
        attack = [ssh(i) for i in range(10)]
        incident, = dt.detect([*attack, ssh(20, "login_success"), ssh(21, "login_success")])
        self.assertEqual((incident.severity, incident.compromised), ("critical", ["root"]))
        for other in (ssh(20, "login_success", ip="198.51.100.2"), ssh(9 + 601, "login_success")):
            self.assertEqual(dt.detect([*attack, other])[0].severity, "high")

    def test_success_before_the_threshold(self):
        # Mot de passe trouvé au 6e essai, puis l'attaque continue
        success = ssh(5.5, "login_success")
        incident, = dt.detect([*(ssh(i) for i in range(5)), success, *(ssh(i) for i in range(6, 11))])
        self.assertEqual((incident.severity, incident.compromised), ("critical", ["root"]))
        # Trois erreurs puis une connexion : un utilisateur ordinaire
        self.assertEqual(dt.detect([*(ssh(i) for i in range(3)), success]), [])
        # Connexion trop ancienne pour être liée à l'attaque
        old = [ssh(0), ssh(1, "login_success"), ssh(500), *(ssh(1000 + i) for i in range(10))]
        self.assertEqual(dt.detect(old)[0].severity, "high")

    def test_success_on_the_first_attempt(self):
        # Le premier compte essayé est le bon, puis l'attaque continue sur les autres
        incident, = dt.detect([ssh(0, "login_success", user="alice"),
                               *(ssh(i, user=f"u{i}") for i in range(1, 6))])
        self.assertEqual((incident.severity, incident.compromised), ("critical", ["alice"]))
        # La connexion est proche du dernier échec, mais pas du premier
        events = [ssh(0), ssh(500, "login_success"), *(ssh(700 + i) for i in range(10))]
        self.assertEqual(dt.detect(events)[0].compromised, ["root"])
        # Des connexions normales ne déclenchent rien
        self.assertEqual(dt.detect(ssh(i, "login_success", user=f"u{i}") for i in range(50)), [])

    def test_ipv6_attacker_changing_address(self):
        incident, = dt.detect(ssh(i, ip=f"2001:db8:0:1::{i:x}") for i in range(10))
        self.assertEqual(incident.source, "2001:db8:0:1::/64")
        self.assertEqual(dt.detect(ssh(i, ip=f"2001:db8:0:{i:x}::1") for i in range(10)), [])
        self.assertEqual(source_key("fe80::1%eth0"), "fe80::/64")

    def test_unsure_addresses_are_counted_together(self):
        incident, = dt.detect(ssh(i, ip="") for i in range(10))
        self.assertEqual(incident.source, "")
        incident, = dt.detect([*(ssh(i, ip="") for i in range(10)), ssh(11, "login_success", ip="")])
        self.assertEqual(incident.compromised, [])

    def test_clock_going_back(self):
        incident, = dt.detect(ssh(20 - i) for i in range(10))
        self.assertLess(incident.first, incident.last)
        self.assertEqual(dt.detect(ssh(-i * 3600) for i in range(50)), [])


class SprayingTest(unittest.TestCase):
    def test_threshold(self):
        self.assertEqual(dt.detect(ssh(i, user=f"u{i}") for i in range(4)), [])
        incident, = dt.detect(ssh(i, user=f"u{i}") for i in range(5))
        self.assertEqual((incident.rule, incident.failures, len(incident.accounts)),
                         ("password_spraying", 5, 5))

    def test_window(self):
        self.assertEqual(dt.detect(ssh(i * 151, user=f"u{i}") for i in range(20)), [])

    def test_name_depends_on_attempts_per_account(self):
        for tries, rule in ((3, "password_spraying"), (4, "brute_force")):
            incident, = dt.detect(ssh(i, user=f"u{i % 6}") for i in range(6 * tries))
            self.assertEqual(incident.rule, rule)

    def test_few_accounts_with_many_attempts_is_brute_force(self):
        incident, = dt.detect(ssh(i, user=f"u{i % 4}") for i in range(12))  # 3 essais sur chacun
        self.assertEqual(incident.rule, "brute_force")

    def test_invalid_user_line_does_not_count_twice(self):
        events = [event for i in range(5) for event in
                  (ssh(i, "invalid_user", user=f"u{i}", method=""), ssh(i, user=f"u{i}"))]
        incident, = dt.detect(events)
        self.assertEqual((incident.rule, incident.failures), ("password_spraying", 5))

    def test_enumeration_without_password(self):
        incident, = dt.detect(ssh(i, "invalid_user", user=f"u{i}", method="") for i in range(8))
        self.assertEqual((incident.rule, incident.failures, len(incident.accounts)),
                         ("account_enumeration", 0, 8))

    def test_success_is_critical(self):
        incident, = dt.detect([*(ssh(i, user=f"u{i}") for i in range(6)), ssh(9, "login_success", user="u7")])
        self.assertEqual((incident.severity, incident.compromised), ("critical", ["u7"]))


class MemoryTest(unittest.TestCase):
    def test_invented_accounts_are_limited(self):
        incident, = dt.detect(ssh(0, user=f"{i}" + "x" * 10_000) for i in range(3000))
        self.assertEqual((incident.failures, len(incident.accounts)), (3000, dt.MAX_ACCOUNTS))
        self.assertLessEqual(max(map(len, incident.accounts)), dt.MAX_NAME)

    def test_repeated_name_without_password_keeps_one_entry(self):
        detector = dt.LoginDetector()
        for _ in range(1000):
            detector.process(ssh(0, "invalid_user", user="x", method=""))
        self.assertEqual(len(detector._sources.states[ATTACKER].recent), 1)

    def test_inactive_sources_are_forgotten(self):
        detector = dt.LoginDetector()
        for i in range(CLEANUP_EVERY * 2):
            detector.process(ssh(i, ip=f"10.{i >> 16}.{i >> 8 & 255}.{i & 255}"))
        self.assertLess(len(detector._sources.states), 700)


class DetectCommandTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def write(self, name, seconds, result="Failed", user="root"):
        path = self.dir / name
        path.write_text("".join(
            f"{(START + timedelta(seconds=s)).isoformat()} srv sshd[1]: {result} password for {user} "
            f"from {ATTACKER} port 1 ssh2\n" for s in seconds), encoding="utf-8")
        return str(path)

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["detect", *args])
        return code, out.getvalue(), err.getvalue()

    def test_attack_split_over_two_files_in_any_order(self):
        new, old = self.write("auth", range(5, 10)), self.write("auth.1", range(5))
        code, out, _ = self.run_cli(new, old)
        self.assertEqual(code, 1)
        self.assertIn("[ÉLEVÉE] Brute-force SSH depuis 203.0.113.7", out)
        self.assertIn("10 échec(s) sur 1 compte(s) : root (10)", out)
        self.assertIn("1 alerte(s)", out)

    def test_no_alert(self):
        code, out, _ = self.run_cli(self.write("auth", range(3)))
        self.assertEqual((code, "0 alerte(s)" in out), (0, True))

    def test_json_and_critical(self):
        files = self.write("a", range(10)), self.write("b", [30], result="Accepted")
        code, out, err = self.run_cli("--json", *files)
        alert, = map(json.loads, out.splitlines())
        self.assertEqual((code, alert["severity"], alert["compromised"]), (1, "critical", ["root"]))
        self.assertIn("1 alerte(s)", err)

    def test_missing_file_is_an_error_but_alerts_are_shown(self):
        code, out, err = self.run_cli(str(self.dir / "absent"), self.write("auth", range(10)))
        self.assertEqual(code, 2)
        self.assertIn("Erreur", err)
        self.assertIn("1 alerte(s)", out)

    def test_hostile_account_name(self):
        _, out, _ = self.run_cli(self.write("auth", range(10), user="x\x1b[2Jy"))
        self.assertNotIn("\x1b", out)


if __name__ == "__main__":
    unittest.main()
