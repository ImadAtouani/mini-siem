import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from test_rules import ATTACKER, run, ssh, web

from minisiem.__main__ import main

HOUR = 3600


def scan(start=0, **options):
    paths = ("/.env", "/.git/config", "/backup.zip")
    return [web(start + i, path, 404, **options) for i, path in enumerate(paths)]


def attack(start=0, **options):
    return [ssh(start + i, **options) for i in range(10)]


class CorrelationTest(unittest.TestCase):
    def rules(self, events, **settings):
        return [(a.incident.rule, a.severity) for a in run(events, **settings).alerts]

    def test_both_attacks_become_one_alert(self):
        for events in ([*scan(), *attack(60)], [*attack(), *scan(60)]):
            alert, = run(events).alerts
            self.assertEqual((alert.incident.rule, alert.severity), ("multi_vector", "high"))
            self.assertEqual(alert.techniques, ["T1110.001", "T1595.003"])
            self.assertEqual(alert.incident.first, events[0].time)
            self.assertEqual(alert.incident.last, events[-1].time)

    def test_login_without_any_failure_after_a_scan(self):
        alert, = run([*scan(), ssh(HOUR, "login_success", user="deploy")]).alerts
        self.assertEqual((alert.incident.rule, alert.severity, alert.incident.logins),
                         ("multi_vector", "critical", ["deploy"]))
        self.assertIn("T1078", alert.techniques)

    def test_login_between_the_first_request_and_the_alert(self):
        events = [*scan()[:2], ssh(1.5, "login_success"), scan()[2]]
        self.assertEqual(self.rules(events), [("multi_vector", "critical")])

    def test_unrelated_logins(self):
        scan_only = [("web_scan", "medium")]
        self.assertEqual(self.rules([ssh(0, "login_success"), *scan(60)]), scan_only)              # avant
        self.assertEqual(self.rules([*scan(), ssh(25 * HOUR, "login_success")]), scan_only)        # trop tard
        self.assertEqual(self.rules([*scan(), ssh(60, "login_success", ip="192.0.2.8")]), scan_only)

    def test_delay_is_configurable(self):
        events = [*scan(), *attack(2 * HOUR)]
        self.assertEqual(len(run(events).alerts), 1)
        self.assertEqual(len(run(events, correlation_hours=1).alerts), 2)
        self.assertEqual(len(run([*scan(), *attack(30 * HOUR)]).alerts), 2)

    def test_same_kind_or_other_source_is_not_combined(self):
        self.assertEqual(self.rules([*attack(), *attack(HOUR)]), [("brute_force", "high")] * 2)
        self.assertEqual(len(run([*scan(), *attack(60, ip="192.0.2.8")]).alerts), 2)

    def test_ipv6_network(self):
        events = [*scan(ip="2001:db8::1"), ssh(60, "login_success", ip="2001:db8::2")]
        self.assertEqual(self.rules(events), [("multi_vector", "critical")])

    def test_disabled_rules(self):
        engine = run([*scan(), *attack(60)], disabled=["web_scan"])
        self.assertEqual(([a.incident.rule for a in engine.alerts], engine.hidden), (["brute_force"], 1))
        # Le scan a permis de se connecter : il n'est plus masqué
        engine = run([*scan(), ssh(60, "login_success")], disabled=["web_scan"])
        self.assertEqual(([a.severity for a in engine.alerts], engine.hidden), (["critical"], 0))


class CombinedCommandTest(unittest.TestCase):
    def test_two_logs(self):
        with tempfile.TemporaryDirectory() as tmp:
            auth, access = Path(tmp) / "auth", Path(tmp) / "access"
            access.write_text("".join(
                f'{ATTACKER} - - [31/Dec/2026:10:00:0{i} +0100] "GET {e.path} HTTP/1.1" 404 5 "-" "-"\n'
                for i, e in enumerate(scan())), encoding="utf-8")
            auth.write_text(f"2026-12-31T09:30:00Z srv sshd[1]: Accepted password for deploy from {ATTACKER} "
                            "port 1 ssh2\n", encoding="utf-8")
            for args in ((), ("--json",)):
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(main(["detect", str(auth), str(access), *args]), 1)
                if args:
                    alert = json.loads(out.getvalue())
                    self.assertEqual((alert["rule"], alert["severity"], alert["logins"],
                                      alert["incidents"][0]["rule"]),
                                     ("multi_vector", "critical", ["deploy"], "web_scan"))
                else:
                    self.assertIn("[CRITIQUE] Attaque combinée SSH et web depuis 203.0.113.7", out.getvalue())
                    self.assertIn("après le début de l'attaque web : deploy.", out.getvalue())


if __name__ == "__main__":
    unittest.main()
