import contextlib
import io
import json
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from minisiem.__main__ import main
from minisiem.detect_web import MAX_EXPOSED, MAX_SAMPLES, MAX_TEXT, WebDetector, clean_paths
from minisiem.events import Event

START = datetime(2026, 12, 30, 9, 0, tzinfo=timezone.utc)
ATTACKER = "203.0.113.7"
BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/140.0"


def web(seconds=0, path="/", status=200, agent=BROWSER, ip=ATTACKER, size=100):
    return Event(START + timedelta(seconds=seconds), "web", "request", ip, method="GET", path=path,
                 status=status, size=size, agent=agent)


def detect(events):
    detector = WebDetector()
    for event in events:
        detector.process(event)
    return detector.incidents


class ScanTest(unittest.TestCase):
    def test_many_missing_pages(self):
        self.assertEqual(detect(web(i, f"/p{i}", 404) for i in range(19)), [])
        incident, = detect(web(i, f"/p{i}", 404) for i in range(25))
        self.assertEqual((incident.rule, incident.severity, incident.requests), ("web_scan", "medium", 25))
        self.assertEqual(incident.findings, {"not_found": 25})
        self.assertEqual(incident.samples["not_found"], [f"/p{i}" for i in range(MAX_SAMPLES)])

    def test_same_missing_page_is_not_a_scan(self):
        self.assertEqual(detect(web(i, f"/logo.png?v={i}", 404) for i in range(200)), [])

    def test_long_paths_with_the_same_start_are_different(self):
        incident, = detect(web(i, "/" + "a" * 500 + str(i), 404) for i in range(20))
        self.assertLessEqual(max(map(len, incident.samples["not_found"])), MAX_TEXT)

    def test_window(self):
        self.assertEqual(detect(web(i * 32, f"/p{i}", 404) for i in range(100)), [])

    def test_one_alert_per_scan(self):
        self.assertEqual(len(detect(web(i * 10, f"/p{i}", 404) for i in range(1000))), 1)

    def test_ordinary_visit(self):
        pages = [web(i, f"/article/{i}") for i in range(300)] + [web(301, "/favicon.ico", 404)]
        self.assertEqual(detect(pages), [])

    def test_ipv6_network(self):
        incident, = detect(web(i, f"/p{i}", 404, ip=f"2001:db8::{i:x}") for i in range(20))
        self.assertEqual(incident.source, "2001:db8::/64")


class SensitivePathTest(unittest.TestCase):
    def test_three_different_paths(self):
        paths = ["/.env", "/.git/config", "/wp-login.php"]
        self.assertEqual(detect(web(i, p, 404) for i, p in enumerate(paths[:2])), [])
        incident, = detect(web(i, p, 404) for i, p in enumerate(paths))
        self.assertEqual(incident.findings["sensitive_path"], 3)

    def test_existing_admin_pages_are_ordinary(self):
        # Sur un site WordPress, ces pages existent et l'administrateur les utilise
        pages = ["/wp-login.php", "/wp-admin/", "/wp-admin/index.php", "/xmlrpc.php"]
        self.assertEqual(detect(web(i, p) for i, p in enumerate(pages * 20)), [])

    def test_served_secret_is_critical_at_once(self):
        for path in ("/.env", "/.env.local", "/.git/config", "/app/.git/HEAD", "/backup.zip", "/dump.sql.gz",
                     "/wp-config.php.bak", "/.aws/credentials", "/actuator/env"):
            incident, = detect([web(path=path)])
            self.assertEqual((incident.severity, incident.exposed), ("critical", [path.lower()]))
        self.assertEqual(detect([web(path="/.env", status=403)]), [])
        self.assertEqual(detect([web(path="/.env", size=0)]), [])

    def test_ordinary_names_are_not_secrets(self):
        for path in ("/environment", "/.well-known/security.txt", "/blog/.github", "/sql", "/a.env.html",
                     "/wp-config.php", "/gitconfig", "/backup", "/recherche?q=/.env"):
            self.assertEqual(detect([web(path=path)]), [], path)

    def test_disguised_paths(self):
        for path in ("//.env", "/./.env", "/%2eenv", "/%252eenv", "/.ENV", "/.env/", "/.env?x=1", "/.env%00",
                     "/a\\.env", "http://exemple.fr/.env",
                     "/.git/x/../config", "/.git/x/%2e%2e/config", "/.env#x",
                     "/x/..;/.env", "/.env;jsessionid=1",
                     "/.env/.", "/.git/;x/../config", "/.aws/;/../credentials", "/.git//../config",
                     "/.git/a%5cb/../config", "/.git/a%252fb/../config", "/.git\\config",
                     "/%2eenv;a%2fb", "/%2egit/config;a%2fb", "/%252eenv;a%252fb", "/.git%5cconfig;a%2fb",
                     "/.env;/", "/.env ;x"):
            self.assertEqual(detect([web(path=path)])[0].severity, "critical", path)
        self.assertEqual(clean_paths("/a//b/././c"), ["/a/b/c"])
        self.assertEqual(clean_paths("/../../a"), ["/a"])
        self.assertEqual(set(clean_paths("/a/;x/../b")), {"/a/b", "/b"})


class ToolTest(unittest.TestCase):
    def test_known_tools(self):
        for agent, name in (("sqlmap/1.9#stable (https://sqlmap.org)", "sqlmap"),
                            ("Mozilla/5.00 (Nikto/2.5.0)", "nikto"),
                            ("Mozilla/5.0 (compatible; Nmap Scripting Engine)", "nmap scripting engine")):
            incident, = detect([web(agent=agent)])
            self.assertEqual((incident.severity, incident.tools), ("medium", [name]))

    def test_ordinary_clients(self):
        for agent in (BROWSER, "curl/8.0", "python-requests/2.32", "", "Googlebot/2.1", "Hydrate/1.0"):
            self.assertEqual(detect([web(agent=agent)]), [], agent)


class InjectionTest(unittest.TestCase):
    def test_one_request_is_enough(self):
        incident, = detect([web(path="/p?id=1%27%20or%20%271%27=%271")])
        self.assertEqual((incident.rule, incident.severity, incident.findings),
                         ("web_injection", "high", {"sqli": 1}))
        self.assertEqual(incident.samples["sqli"], ["/p?id=1%27%20or%20%271%27=%271"])

    def test_scan_that_becomes_an_attack(self):
        incident, = detect([web(0, agent="sqlmap/1.9"), web(1, "/p?q=<script>x</script>")])
        self.assertEqual((incident.rule, incident.findings), ("web_injection", {"tool": 1, "xss": 1}))

    def test_other_headers(self):
        incident, = detect([web(path="/p?token=abc", agent="x' or 1=1")])
        self.assertEqual(incident.samples["sqli"], ["/p [navigateur : x' or 1=1]"])


class RobustnessTest(unittest.TestCase):
    def test_limits(self):
        incident, = detect(web(i * 0.01, f"/{i}/.env") for i in range(500))
        self.assertEqual((incident.requests, len(incident.exposed), incident.exposed_more),
                         (500, MAX_EXPOSED, 500 - MAX_EXPOSED))

    def test_variants_of_one_file_are_listed_once(self):
        incident, = detect(web(i, "/" + "x/../" * i + ".env") for i in range(30))
        self.assertEqual((incident.exposed, incident.exposed_more), (["/.env"], 0))

    def test_long_path_cannot_hide_the_file(self):
        incident, = detect([web(path="/" + "a" * 5000 + "/.env")])
        self.assertTrue(incident.exposed[0].endswith("/.env"))
        self.assertTrue(incident.samples["sensitive_path"][0].endswith("/.env"))

    def test_hostile_text_is_fast(self):
        start = time.perf_counter()
        for text in ("/" * 200_000, "/." * 100_000, "/.env." * 40_000, "%25" * 80_000, "/a" * 100_000,
                     "/" + "a-" * 100_000, "/.git/logs/" * 20_000,
                     "/%25255c;" * 20_000, "//;\\" * 50_000):
            detect([web(path=text, status=404, agent=text)])
        self.assertLess(time.perf_counter() - start, 5)


class WebCommandTest(unittest.TestCase):
    def run_cli(self, *lines, args=()):
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "access"
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = main(["detect", str(path), *args])
        return code, out.getvalue()

    def line(self, path, status=404, agent="-"):
        return f'{ATTACKER} - - [30/Dec/2026:10:00:00 +0100] "GET {path} HTTP/1.1" {status} 50 "-" "{agent}"'

    def test_scan(self):
        code, out = self.run_cli(self.line("/.env", 200), self.line("/x\\x1b[2J", agent="nikto"))
        self.assertEqual(code, 1)
        self.assertIn("[CRITIQUE] Scan web depuis 203.0.113.7", out)
        self.assertIn("fichier sensible donné par le serveur : /.env", out)
        self.assertIn("outil(s) : nikto", out)
        self.assertNotIn("\x1b", out)

    def test_json_and_order_with_ssh(self):
        ssh = [f"2026-12-30T08:00:{i:02}Z srv sshd[1]: Failed password for root from 198.51.100.9 port 1 ssh2"
               for i in range(10)]
        _, out = self.run_cli(*ssh, self.line("/.env", 200), self.line("/", 200, agent="sqlmap/1.9")
                              .replace(ATTACKER, "192.0.2.4"), args=["--json"])
        self.assertEqual([(a["rule"], a["severity"]) for a in map(json.loads, out.splitlines())],
                         [("web_scan", "critical"), ("brute_force", "high"), ("web_scan", "medium")])


if __name__ == "__main__":
    unittest.main()
