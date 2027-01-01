import contextlib
import csv
import io
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock

from test_rules import ATTACKER, BRUTE_FORCE, START, run, ssh, web

from minisiem.__main__ import main
from minisiem.export import csv_safe, export
from minisiem.store import Store, StoreError

SCAN = [web(i, path, 404) for i, path in enumerate(("/.env", "/.git/config", "/backup.zip"), start=60)]


class TempTestCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.path = self.dir / "alertes.db"


class StoreTest(TempTestCase):
    def setUp(self):
        super().setUp()
        self.store = Store(self.path)
        self.addCleanup(self.store.close)

    def save(self, events, **settings):
        return self.store.save(run(events, **settings).alerts)

    def rules(self):
        return [(a.rule, a.severity) for a in self.store.alerts()]

    def test_same_log_twice(self):
        self.assertEqual(self.save(BRUTE_FORCE), (1, 0))
        self.assertEqual(self.save(BRUTE_FORCE), (0, 0))
        alert, = self.store.alerts()
        self.assertEqual((alert.rule, alert.source, alert.data["failures"]), ("brute_force", ATTACKER, 10))
        self.assertIn("10 échec(s)", alert.details)

    def test_attack_goes_on_then_succeeds(self):
        self.save(BRUTE_FORCE)
        more = [ssh(i) for i in range(20)]
        self.assertEqual(self.save(more), (0, 1))
        self.assertEqual(self.save([*more, ssh(30, "login_success")]), (0, 1))
        self.assertEqual(self.rules(), [("brute_force", "critical")])

    def test_partial_log_never_weakens_an_alert(self):
        self.save([*BRUTE_FORCE, *(ssh(i) for i in range(10, 20)), ssh(30, "login_success")])
        self.assertEqual(self.save(BRUTE_FORCE), (0, 0))
        self.assertEqual((self.store.alerts()[0].data["failures"], self.rules()),
                         (20, [("brute_force", "critical")]))

    def test_separate_alerts_become_one(self):
        self.assertEqual(self.save(BRUTE_FORCE), (1, 0))
        self.assertEqual(self.save(SCAN), (1, 0))
        self.assertEqual(self.save([*BRUTE_FORCE, *SCAN]), (0, 1))
        self.assertEqual(self.rules(), [("multi_vector", "high")])
        # Un seul des deux logs ensuite : toujours une seule alerte
        self.assertEqual((self.save(BRUTE_FORCE), self.save(SCAN)), ((0, 0), (0, 0)))
        self.assertEqual(self.rules(), [("multi_vector", "high")])

    def test_new_incident_is_not_lost_when_the_store_knows_more(self):
        self.save([*BRUTE_FORCE, ssh(20, "login_success")])
        # Analyse sans la connexion réussie, mais avec un scan inconnu de la base
        self.assertEqual(self.save([*BRUTE_FORCE, *SCAN]), (1, 0))
        self.assertEqual(sorted(self.rules()), [("brute_force", "critical"), ("multi_vector", "high")])
        # Tous les logs : une seule alerte, qui contient tout
        everything = [*BRUTE_FORCE, ssh(20, "login_success"), *SCAN]
        self.assertEqual(self.save(everything), (0, 1))
        self.assertEqual(self.rules(), [("multi_vector", "critical")])

    def test_every_new_fact_is_kept(self):
        attack = [*BRUTE_FORCE, ssh(20, "login_success", user="alice")]
        self.save(attack)
        # Même gravité, même durée, mais un deuxième compte compromis
        self.assertEqual(self.save([*attack, ssh(21, "login_success", user="bob")]), (0, 1))
        self.assertEqual(self.store.alerts()[0].data["compromised"], ["alice", "bob"])
        # Plus long mais sans les connexions : aucun des deux n'efface l'autre
        self.assertEqual(self.save([ssh(i) for i in range(30)]), (1, 0))
        self.assertEqual(sorted(len(a.data["compromised"]) for a in self.store.alerts()), [0, 2])

    def test_second_exposed_file(self):
        self.save([web(path="/.env")])
        self.assertEqual(self.save([web(path="/.env"), web(1, "/.git/config")]), (0, 1))

    def test_key_does_not_change_with_late_events(self):
        self.save(BRUTE_FORCE)
        self.save([*BRUTE_FORCE, ssh(-5)])   # ligne en retard : le début recule
        self.assertEqual(len(self.store.alerts()), 1)

    def test_filters(self):
        self.save([*BRUTE_FORCE, *(web(i, ip="192.0.2.4", agent="nikto") for i in (0, 86_400))])
        self.assertEqual(len(self.store.alerts()), 3)
        self.assertEqual(len(self.store.alerts(severity="high")), 1)
        self.assertEqual(len(self.store.alerts(since=START + timedelta(hours=1))), 1)

    def test_all_or_nothing(self):
        alerts = run([*BRUTE_FORCE, *(ssh(i, ip="192.0.2.4") for i in range(10))]).alerts
        full = sqlite3.OperationalError("disque plein")
        with mock.patch.object(Store, "_save_one", side_effect=["new", full]), self.assertRaises(StoreError):
            self.store.save(alerts)
        self.assertEqual(self.store.save(alerts), (2, 0))   # la base n'est pas restée bloquée

    def test_two_programs_at_once(self):
        with Store(self.path) as other:
            self.save(BRUTE_FORCE)
            self.assertEqual(len(other.alerts()), 1)

    def test_long_campaign(self):
        events = [ssh(day * 3600 + i) for day in range(1100) for i in range(10)] + [web(5, agent="nikto")]
        self.assertEqual(self.save(sorted(events, key=lambda e: e.time)), (1, 0))

    @unittest.skipIf(sys.platform == "win32", "droits POSIX")
    def test_private_file(self):
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)


class WrongFileTest(TempTestCase):
    def test_other_files_are_refused_and_untouched(self):
        with contextlib.closing(sqlite3.connect(self.path)) as db:
            db.execute("CREATE TABLE autre (x)")
        text = self.dir / "texte.db"
        text.write_text("pas une base" * 100, encoding="utf-8")
        for path in (self.path, text):
            before = path.read_bytes()
            with self.assertRaises(StoreError):
                Store(path)
            self.assertEqual(path.read_bytes(), before)

    def test_missing(self):
        with self.assertRaises(StoreError):
            Store(self.path, create=False)
        self.assertFalse(self.path.exists())
        with self.assertRaises(StoreError):
            Store(self.dir / "absent" / "a.db")


class ExportTest(TempTestCase):
    def setUp(self):
        super().setUp()
        with Store(self.path) as store:
            store.save(run([*BRUTE_FORCE[:9], ssh(9, user="=é\n\x1b")]).alerts)
            self.alerts = store.alerts()

    def test_json(self):
        export(self.alerts, self.dir / "a.json")
        alert, = json.loads((self.dir / "a.json").read_text(encoding="utf-8"))
        self.assertEqual((alert["id"], alert["rule"], alert["failures"]), (1, "brute_force", 10))

    def test_csv(self):
        export(self.alerts, self.dir / "a.csv")
        with open(self.dir / "a.csv", encoding="utf-8-sig", newline="") as file:
            row, = csv.DictReader(file)
        self.assertEqual((row["source"], row["techniques"]), (ATTACKER, "T1110.001"))
        self.assertIn("é", row["details"])
        self.assertNotIn("\x1b", row["details"])

    def test_formulas(self):
        for text in ("=1+1", "+1", "-1", "@A1", "\n=1"):
            self.assertEqual(csv_safe(text), "'" + text)
        self.assertEqual(csv_safe("203.0.113.7"), "203.0.113.7")
        self.assertEqual(csv_safe("a;=1\t=1"), "a,=1 =1")

    def test_french_spreadsheet(self):
        # Coupé aux « ; », aucun morceau ne doit commencer comme une formule
        with Store(self.dir / "b.db") as store:
            store.save(run([ssh(i, user='";=1+1;"x\t=2') for i in range(10)]).alerts)
            export(store.alerts(), self.dir / "b.csv")
        with open(self.dir / "b.csv", encoding="utf-8-sig", newline="") as file:
            for delimiter in ";,\t":
                file.seek(0)
                for row in csv.reader(file, delimiter=delimiter):
                    self.assertFalse([cell for cell in row if cell.startswith(("=", "+", "-", "@"))])

    def test_failed_export_keeps_the_old_file(self):
        target = self.dir / "a.json"
        target.write_text("ancien", encoding="utf-8")
        with mock.patch("minisiem.export.os.replace", side_effect=OSError("refusé")):
            with self.assertRaises(OSError):
                export(self.alerts, target)
        self.assertEqual(target.read_text(encoding="utf-8"), "ancien")
        self.assertEqual([p.name for p in self.dir.iterdir() if p.name.startswith(".minisiem")], [])
        with self.assertRaises(ValueError):
            export(self.alerts, self.dir / "a.txt")


class StoreCommandTest(TempTestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main([str(arg) for arg in args])
        return code, out.getvalue(), err.getvalue()

    def test_save_read_export(self):
        log = self.dir / "auth"
        log.write_text("".join(
            f"2027-01-01T09:00:{i:02}Z srv sshd[1]: Failed password for root from {ATTACKER} port 1 ssh2\n"
            for i in range(10)), encoding="utf-8")
        self.assertIn("1 nouvelle(s), 0 mise(s) à jour", self.run_cli("detect", "--db", self.path, log)[1])
        self.assertIn("0 nouvelle(s), 0 mise(s) à jour", self.run_cli("detect", "--db", self.path, log)[1])
        code, out, _ = self.run_cli("alerts", self.path)
        self.assertEqual(code, 0)
        self.assertIn(f"[ÉLEVÉE] Brute-force SSH depuis {ATTACKER}  (n° 1)", out)
        self.assertIn("  10 échec(s) sur 1 compte(s) : root (10)", out)
        self.assertIn("0 alerte(s)", self.run_cli("alerts", self.path, "--since", "2027-01-02")[1])
        _, out, _ = self.run_cli("alerts", self.path, "--export", self.dir / "a.csv")
        self.assertIn("1 alerte(s) exportée(s)", out)
        self.assertTrue((self.dir / "a.csv").exists())

    def test_errors(self):
        code, _, err = self.run_cli("alerts", self.path)
        self.assertEqual((code, "introuvable" in err), (2, True))
        for args in (("--since", "hier"), ("--export", "a.txt"), ("--severity", "x")):
            with self.assertRaises(SystemExit):
                self.run_cli("alerts", self.path, *args)


if __name__ == "__main__":
    unittest.main()
