import contextlib
import io
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from minisiem import mitre, rules
from minisiem.__main__ import main
from minisiem.engine import Engine
from minisiem.events import Event

START = datetime(2026, 12, 31, 9, 0, tzinfo=timezone.utc)
ATTACKER = "203.0.113.7"


def ssh(seconds, action="login_failed", ip=ATTACKER, user="root"):
    return Event(START + timedelta(seconds=seconds), "ssh", action, ip, user=user, method="password")


def web(seconds=0, path="/", status=200, agent="", ip=ATTACKER):
    return Event(START + timedelta(seconds=seconds), "web", "request", ip, method="GET", path=path,
                 status=status, size=100, agent=agent)


def run(events, **settings):
    engine = Engine(rules.parse(settings))
    for event in events:
        engine.process(event)
    return engine


BRUTE_FORCE = [ssh(i) for i in range(10)]


class ParseTest(unittest.TestCase):
    def test_defaults_can_be_written_and_read_back(self):
        self.assertEqual(rules.parse({}), rules.Rules())
        self.assertEqual(rules.parse(rules.Rules().to_dict()), rules.Rules())

    def test_partial_file_keeps_defaults(self):
        found = rules.parse({"ssh": {"failures": 3}, "severity": {"web_scan": "high"}})
        self.assertEqual((found.failures, found.accounts, found.severity["web_scan"],
                          found.severity["brute_force"]), (3, 5, "high", "high"))

    def test_every_mistake_is_refused(self):
        for data in ([], {"shh": {}}, {"ssh": {"failure": 3}}, {"ssh": 3}, {"ssh": {"failures": 0}},
                     {"ssh": {"failures": True}}, {"ssh": {"failures": "3"}}, {"ssh": {"failures": 2.5}},
                     {"window_minutes": 10**9}, {"severity": {"web_scan": "critical"}},
                     {"severity": {"web_scan": ["high"]}}, {"severity": {"autre": "high"}},
                     {"disabled": ["autre"]}, {"disabled": "web_scan"}, {"disabled": [1]},
                     {"trusted": ["exemple.fr"]}, {"trusted": ["192.0.2.1/24"]}):
            with self.assertRaises(rules.RulesError, msg=str(data)):
                rules.parse(data)

    def test_unreadable_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "regles.json"
            with self.assertRaises(rules.RulesError):
                rules.load(path)
            for content in (b"{", b"\xff\xfe", b'{"disabled": [], "disabled": []}', b"[" * 100_000):
                path.write_bytes(content)
                with self.assertRaises(rules.RulesError):
                    rules.load(path)
            path.write_bytes(b'\xef\xbb\xbf{"window_minutes": 5}')   # Bloc-notes ajoute une marque au début
            self.assertEqual(rules.load(path).window_minutes, 5)


class EngineTest(unittest.TestCase):
    def test_thresholds(self):
        self.assertEqual(len(run(BRUTE_FORCE[:3], ssh={"failures": 3}).alerts), 1)
        self.assertEqual(run(BRUTE_FORCE, ssh={"failures": 11}).alerts, [])
        self.assertEqual(run(BRUTE_FORCE[::9] * 5, window_minutes=1).alerts[0].incident.failures, 10)
        alert, = run([ssh(i, user=f"u{i}") for i in range(3)], ssh={"accounts": 3}).alerts
        self.assertEqual(alert.incident.rule, "password_spraying")
        self.assertEqual(len(run([web(path="/.env", status=404)], web={"sensitive_paths": 1}).alerts), 1)

    def test_severity(self):
        alert, = run(BRUTE_FORCE, severity={"brute_force": "medium"}).alerts
        self.assertEqual((alert.severity, alert.to_dict()["severity"]), ("medium", "medium"))

    def test_disabled_rule_is_counted(self):
        engine = run(BRUTE_FORCE, disabled=["brute_force"])
        self.assertEqual((engine.alerts, engine.hidden), ([], 1))

    def test_attack_shaped_like_a_disabled_rule_is_shown(self):
        # 40 échecs sur 20 comptes : du password spraying par son nom, mais aussi du brute-force
        events = [ssh(i, user=f"u{i % 20}") for i in range(40)]
        alert, = run(events, disabled=["password_spraying"], severity={"brute_force": "medium"}).alerts
        self.assertEqual((alert.incident.rule, alert.rule, alert.severity, alert.to_dict()["rule"]),
                         ("password_spraying", "brute_force", "medium", "brute_force"))
        # Une recherche de comptes, avec un seul essai de mot de passe pour changer son nom
        search = [ssh(i, "invalid_user", user=f"u{i}") for i in range(8)]
        alert, = run([*search, ssh(9)], disabled=["password_spraying"]).alerts
        self.assertEqual((alert.incident.rule, alert.rule), ("password_spraying", "account_enumeration"))
        # Mais un vrai password spraying sur des comptes inexistants n'est pas une recherche de comptes
        spraying = [event for i in range(8) for event in
                    (ssh(i, "invalid_user", user=f"u{i}"), ssh(i, user=f"u{i}"))]
        self.assertEqual(run(spraying, disabled=["password_spraying"]).hidden, 1)
        # Un gros scan avec une injection au milieu
        scan = [web(i, f"/p{i}", 404) for i in range(20)]
        alert, = run([*scan, web(30, "/?q=<script>")], disabled=["web_injection"]).alerts
        self.assertEqual((alert.rule, alert.severity), ("web_scan", "medium"))
        alert, = run([web(0, agent="nikto"), web(1, "/?q=<script>")], disabled=["web_scan"]).alerts
        self.assertEqual(alert.rule, "web_injection")
        # Tout ce qui a été atteint est désactivé
        self.assertEqual(run([web(path="/?q=<script>")], disabled=["web_injection"]).hidden, 1)
        self.assertEqual(run(events, disabled=["password_spraying", "brute_force"]).hidden, 1)

    def test_highest_severity_of_the_matched_rules(self):
        scan = [web(i, f"/p{i}", 404) for i in range(20)]
        alert, = run([*scan, web(30, "/?q=<script>")],
                     severity={"web_injection": "medium", "web_scan": "high"}).alerts
        self.assertEqual((alert.rule, alert.severity), ("web_injection", "high"))

    def test_successful_attack_is_never_hidden_nor_lowered(self):
        settings = {"disabled": ["brute_force", "web_scan"],
                    "severity": {"brute_force": "medium", "web_scan": "medium"}}
        for events in ([*BRUTE_FORCE, ssh(20, "login_success")], [web(path="/.env")]):
            engine = run(events, **settings)
            self.assertEqual(([a.severity for a in engine.alerts], engine.hidden), (["critical"], 0))

    def test_trusted_sources(self):
        engine = run(BRUTE_FORCE, trusted=["203.0.113.0/24"])
        self.assertEqual((engine.alerts, engine.trusted_events), ([], 10))
        ipv6 = [ssh(i, ip="2001:db8::1") for i in range(10)]
        self.assertEqual(run(ipv6, trusted=["2001:db8::/32", "0.0.0.0/0"]).alerts, [])
        # Une adresse pas sûre n'est jamais de confiance
        self.assertEqual(len(run([ssh(i, ip="") for i in range(10)],
                                 trusted=["0.0.0.0/0", "::/0"]).alerts), 1)


class MitreTest(unittest.TestCase):
    def test_techniques(self):
        cases = [
            (BRUTE_FORCE, ["T1110.001"]),
            ([*BRUTE_FORCE, ssh(20, "login_success")], ["T1078", "T1110.001"]),
            ([ssh(i, user=f"u{i}") for i in range(5)], ["T1110.003"]),
            ([ssh(i, "invalid_user", user=f"u{i}") for i in range(5)], ["T1589"]),
            ([web(path="/.env")], ["T1552.001", "T1595.003"]),
            ([web(agent="nikto")], ["T1595.002"]),
            ([web(path="/?q=<script>"), web(path="/?f=../../x")], ["T1189", "T1190"]),
        ]
        for events, expected in cases:
            alert, = run(events).alerts
            self.assertEqual(alert.techniques, expected)
            self.assertTrue(set(expected) <= set(mitre.NAMES))


class RulesCommandTest(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_printed_rules_can_be_used(self):
        _, out, _ = self.run_cli("rules")
        settings = json.loads(out)
        settings.update(disabled=["web_scan"], trusted=["192.0.2.0/24"])
        with tempfile.TemporaryDirectory() as tmp:
            path, log = Path(tmp) / "regles.json", Path(tmp) / "access"
            path.write_text(json.dumps(settings), encoding="utf-8")
            line = '{} - - [31/Dec/2026:10:00:00 +0100] "GET / HTTP/1.1" 200 5 "-" "nikto"\n'
            log.write_text(line.format(ATTACKER) + line.format("192.0.2.9"), encoding="utf-8")
            code, out, _ = self.run_cli("detect", "--rules", str(path), str(log))
            self.assertEqual(code, 0)
            self.assertIn("0 alerte(s), 1 masquée(s) par les règles", out)
            self.assertIn("1 événement(s) ignoré(s), venus de sources de confiance", out)
            code, out, _ = self.run_cli("detect", str(log))
            self.assertIn("MITRE ATT&CK : T1595.002 Active Scanning: Vulnerability Scanning", out)

    def test_bad_rules_stop_before_reading(self):
        code, out, err = self.run_cli("detect", "--rules", "absent.json", "absent.log")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("absent.json", err)
        self.assertNotIn("absent.log", err)


if __name__ == "__main__":
    unittest.main()
