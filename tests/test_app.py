import csv
import gc
import json
import sys
import time
import unittest
from unittest import mock

try:
    import tkinter as tk
except ImportError:   # paquet python3-tk absent
    HAS_DISPLAY = False
else:
    try:
        tk.Tk().destroy()
        HAS_DISPLAY = True
    except tk.TclError:
        HAS_DISPLAY = False

from test_rules import ATTACKER
from test_store import TempTestCase

from minisiem.store import Store

if HAS_DISPLAY:
    from minisiem import app

AUTH = "".join(f"2027-01-02T09:00:{i:02}Z srv sshd[1]: Failed password for root from {ATTACKER} port 1 ssh2\n"
               for i in range(10))
ACCESS = '192.0.2.44 - - [02/Jan/2027:10:00:00 +0000] "GET /.env HTTP/1.1" 200 50 "-" "nikto"\n'


@unittest.skipUnless(HAS_DISPLAY, "Tkinter ou écran absent")
class AppTestCase(TempTestCase):
    def setUp(self):
        super().setUp()
        self.auth, self.access = self.dir / "auth.log", self.dir / "access.log"
        self.auth.write_text(AUTH, encoding="utf-8")
        self.access.write_text(ACCESS, encoding="utf-8")
        # Exécuté en dernier : les objets Tk sont libérés ici, dans le thread principal, et non plus tard
        # par le ramasse-miettes depuis un thread d'analyse, ce que Tcl refuse (macOS).
        self.addCleanup(gc.collect)
        self.root = tk.Tk()
        if sys.platform != "darwin":
            # Sous macOS, update() ne se termine jamais quand une zone de texte change dans une fenêtre
            # cachée, si une autre fenêtre a été fermée avant (bug de Tk) : elle reste donc visible.
            self.root.withdraw()
        self.addCleanup(self.root.destroy)
        self.app = app.App(self.root)

    def wait(self, condition=None):
        condition = condition or (lambda: not self.app.busy)
        deadline = time.monotonic() + 20
        while not condition():
            self.assertLess(time.monotonic(), deadline, "délai dépassé")
            self.root.update()
            time.sleep(0.01)
        self.root.update()

    def analyze(self, *logs):
        self.app.add_logs(logs)
        self.app.analyze_button.invoke()
        self.wait()

    def rows(self):
        return [self.app.tree.item(row, "values") for row in self.app.tree.get_children()]

    def detail(self):
        return self.app.detail.get("1.0", "end")


class AnalysisTest(AppTestCase):
    def test_empty(self):
        self.assertEqual(self.app.analyze_button["state"], "disabled")
        self.assertEqual(self.app.export_button["state"], "disabled")
        self.assertIn("s'affichera ici", self.detail())

    def test_alerts_and_detail(self):
        self.analyze(self.auth, self.access)
        self.assertEqual([row[:3] for row in self.rows()],
                         [("Critique", "Scan web", "192.0.2.44"), ("Élevée", "Brute-force SSH", ATTACKER)])
        self.assertIn("fichier sensible donné par le serveur : /.env", self.detail())
        self.app.tree.selection_set(self.app.tree.get_children()[1])
        self.root.update()
        self.assertIn("10 échec(s)", self.detail())
        self.assertIn("11 ligne(s) lue(s)", self.app.status["text"])

    def test_filters(self):
        self.analyze(self.auth, self.access)
        self.app.filter.set("Critiques seulement")
        self.assertEqual((len(self.rows()), self.app.count["text"]), (1, "1 alerte(s) sur 2"))
        self.app.filter.set(app.ALL)
        self.app.search.set("203.")
        self.assertEqual([row[2] for row in self.rows()], [ATTACKER])
        self.app.search.set("rien")
        self.assertEqual((self.rows(), self.app.export_button["state"]), ([], "disabled"))

    def test_same_log_is_added_once(self):
        self.app.add_logs([self.auth])
        self.app.add_logs([self.auth, self.access])
        self.assertEqual(len(self.app.logs), 2)
        self.app.clear_button.invoke()
        self.assertEqual(self.app.logs, [])

    def test_problems_are_shown(self):
        self.analyze(self.auth, self.dir / "absent")
        self.assertEqual((len(self.rows()), self.app.status["fg"]), (1, app.RED))
        self.assertIn("absent", self.app.status["text"])
        self.app.clear_logs()
        other = self.dir / "autre.txt"
        other.write_text("bonjour\n", encoding="utf-8")
        self.analyze(other)
        self.assertIn("pas reconnu", self.app.status["text"])

    def test_stop(self):
        def endless(_files, _engine, _on_error, stop, on_progress):
            on_progress(5)
            stop.wait(20)
            return []

        with mock.patch("minisiem.app.analyze", endless):
            self.app.add_logs([self.auth])
            self.app.analyze_button.invoke()
            self.wait(lambda: "5 événements" in self.app.status["text"])
            self.assertEqual(self.app.analyze_button["text"], "Arrêter")
            self.app.analyze_button.invoke()
            self.wait()
        self.assertIn("arrêtée avant la fin", self.app.status["text"])
        self.assertEqual(self.app.analyze_button["text"], "Analyser")

    def test_hostile_text(self):
        self.auth.write_text(AUTH.replace("root", "x\x1b\u202ey"), encoding="utf-8")
        self.analyze(self.auth)
        self.assertNotIn("\u202e", self.detail())
        self.assertNotIn("\x1b", self.detail())

    def test_late_messages_are_ignored(self):
        self.app.events.put((99, "done", "ancienne action", True))
        self.analyze(self.auth)
        self.assertNotIn("ancienne", self.app.status["text"])


class SettingsTest(AppTestCase):
    def test_rules(self):
        path = self.dir / "regles.json"
        path.write_text(json.dumps({"disabled": ["brute_force"]}), encoding="utf-8")
        self.app.set_rules(str(path))
        self.analyze(self.auth)
        self.assertEqual(self.rows(), [])
        self.assertIn("1 alerte(s) masquée(s)", self.app.status["text"])
        path.write_text("{", encoding="utf-8")
        self.app.set_rules(str(path))
        self.assertIn("Règles refusées", self.app.status["text"])

    def test_database_keeps_the_history(self):
        self.app.set_db(str(self.path))
        self.analyze(self.auth)
        self.app.clear_logs()
        self.analyze(self.access)
        self.assertEqual(len(self.rows()), 2)
        with Store(self.path) as store:
            self.assertEqual(len(store.alerts()), 2)
        self.app.alerts = []
        self.app.set_db(str(self.path))
        self.wait()
        self.assertEqual(len(self.rows()), 2)

    def test_wrong_database(self):
        self.app.set_db(str(self.auth))
        self.wait()
        self.assertIn("Base refusée", self.app.status["text"])
        self.assertEqual(self.auth.read_text(encoding="utf-8"), AUTH)

    def test_export_follows_the_filters(self):
        self.analyze(self.auth, self.access)
        self.app.search.set(ATTACKER)
        self.app.export_to(self.dir / "a.csv")
        with open(self.dir / "a.csv", encoding="utf-8-sig", newline="") as file:
            self.assertEqual([row["source"] for row in csv.DictReader(file)], [ATTACKER])
        self.app.export_to(self.dir / "absent" / "a.csv")
        self.assertIn("Export impossible", self.app.status["text"])



class DashboardTest(AppTestCase):
    def texts(self, canvas):
        return [canvas.itemcget(item, "text") for item in canvas.find_all() if canvas.type(item) == "text"]

    def test_charts(self):
        self.assertEqual(self.texts(self.app.timeline_chart), ["Aucune alerte"])
        self.analyze(self.auth, self.access)
        self.assertEqual([tile["text"] for tile in self.app.tiles.values()], ["1", "1", "0"])
        self.assertIn("une barre = 5 min", self.texts(self.app.timeline_chart))
        self.assertEqual(self.texts(self.app.sources_chart)[:3:2], [ATTACKER, "192.0.2.44"])
        bars = [self.app.timeline_chart.itemcget(item, "fill") for item in self.app.timeline_chart.find_all()
                if self.app.timeline_chart.type(item) == "rectangle"]
        self.assertEqual(sorted(bars), sorted([app.RED, app.ORANGE]))

    def test_click_on_a_source(self):
        self.analyze(self.auth, self.access)
        self.app.toggle_source(ATTACKER)
        self.assertEqual([row[2] for row in self.rows()], [ATTACKER])
        self.assertEqual([tile["text"] for tile in self.app.tiles.values()], ["0", "1", "0"])
        self.app.toggle_source(ATTACKER)
        self.assertEqual(len(self.rows()), 2)


class WatchTest(AppTestCase):
    def setUp(self):
        super().setUp()
        patch = mock.patch.object(app, "WATCH_SECONDS", 0.05)
        patch.start()
        self.addCleanup(patch.stop)

    def watch(self, *logs):
        self.app.add_logs(logs)
        self.app.watch_button.invoke()

    def test_live_alerts_then_stop(self):
        self.auth.write_text("".join(AUTH.splitlines(True)[:5]), encoding="utf-8")
        self.app.set_db(str(self.path))
        self.watch(self.auth)
        self.wait(lambda: "5 ligne(s)" in self.app.status["text"])
        self.root.focus_get = lambda: None   # comme si la fenêtre était en arrière-plan
        self.assertEqual((self.rows(), self.app.analyze_button["state"]), ([], "disabled"))
        with open(self.auth, "a", encoding="utf-8") as log:
            log.writelines(AUTH.splitlines(True)[5:])
        self.wait(self.rows)
        self.assertEqual(self.rows()[0][1], "Brute-force SSH")
        self.wait(lambda: self.app.unseen_alerts == 1)
        self.assertIn("(1)", self.root.title())
        self.app.clear_title()
        self.assertEqual(self.app.watch_button["text"], "Arrêter")
        self.app.watch_button.invoke()
        self.wait()
        self.assertEqual((self.app.status["text"], self.app.watch_button["text"], len(self.rows())),
                         ("Surveillance arrêtée.", "Surveiller en direct", 1))
        with Store(self.path) as store:
            self.assertEqual(len(store.alerts()), 1)

    def test_past_attacks_are_shown_without_notice(self):
        self.watch(self.auth)
        self.wait(self.rows)
        self.app.watch_button.invoke()
        self.wait()
        self.assertEqual(self.app.unseen_alerts, 0)

    def test_missing_log(self):
        self.watch(self.dir / "absent")
        self.wait()
        self.assertIn("Surveillance impossible", self.app.status["text"])
        self.assertEqual(self.app.watch_button["text"], "Surveiller en direct")


if __name__ == "__main__":
    unittest.main()
