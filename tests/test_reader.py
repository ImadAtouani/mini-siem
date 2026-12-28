import contextlib
import gzip
import io
import json
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from minisiem import reader
from minisiem.__main__ import main

UTC = timezone.utc
AUTH = (b"Dec 28 10:00:00 srv sshd[1]: Failed password for root from 203.0.113.7 port 1 ssh2\n"
        b"Dec 28 10:00:05 srv CRON[2]: pam_unix(cron:session): session opened for user root\n"
        b"Dec 28 10:00:09 srv sshd[3]: Accepted password for imad from 198.51.100.2 port 5 ssh2\n")

ACCESS = b'203.0.113.7 - - [28/Dec/2026:10:00:00 +0100] "GET / HTTP/1.1" 200 512 "-" "curl/8.0"\n'


class FileTestCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def write(self, name, content):
        path = self.dir / name
        path.write_bytes(content)
        written = datetime(2026, 12, 28, 12, tzinfo=UTC).timestamp()
        os.utime(path, (written, written))
        return path


class ReaderTest(FileTestCase):
    def read(self, path, **options):
        stats = reader.ReadStats()
        return list(reader.read_events(path, stats, tz=options.pop("tz", UTC), **options)), stats

    def test_events_and_stats(self):
        events, stats = self.read(self.write("auth", AUTH))
        self.assertEqual([e.action for e in events], ["login_failed", "login_success"])
        self.assertEqual(events[0].time, datetime(2026, 12, 28, 10, tzinfo=UTC))
        self.assertEqual((stats.lines, stats.events, stats.ignored), (3, 2, 1))

    def test_windows_line_endings_and_missing_last_newline(self):
        events, _ = self.read(self.write("auth", AUTH.replace(b"\n", b"\r\n").rstrip()))
        self.assertEqual(len(events), 2)

    def test_unsure_address_is_kept_and_counted(self):
        line = (b"Dec 28 10:00:00 srv sshd[1]: Failed publickey for invalid user x from 203.0.113.7 port 1 "
                b"ssh2: RSA-CERT SHA256:a ID y from 198.51.100.9 port 1 ssh2: RSA SHA256:b (serial 0) "
                b"CA RSA SHA256:c\n")
        events, stats = self.read(self.write("auth", line + AUTH))
        self.assertEqual((len(events), stats.unattributed), (3, 1))

    def test_only_newline_separates_lines(self):
        # Retour chariot, U+2028... dans un nom : pas de fausse ligne « Accepted »
        for separator in ("\r", "\x0b", "\x85", "\u2028"):
            start = "Dec 28 10:00:00 srv sshd[1]: "
            name = f"x{separator}{start}Accepted password for root from 198.51.100.9 port 1 ssh2"
            line = f"{start}Failed password for invalid user {name} from 203.0.113.7 port 1 ssh2"
            events, stats = self.read(self.write("auth", line.encode() + b"\n"))
            self.assertEqual([(e.action, e.ip) for e in events], [("login_failed", "203.0.113.7")])
            self.assertEqual(stats.lines, 1)

    def test_too_long_line_is_skipped_and_reported(self):
        events, stats = self.read(self.write("auth", b"A" * (reader.MAX_LINE * 2 + 5) + b"\n" + AUTH))
        self.assertEqual((len(events), stats.lines, stats.too_long), (2, 4, 1))

    def test_invalid_utf8(self):
        line = AUTH.splitlines()[0].replace(b"root", b"r\xff\xfet")
        self.assertEqual(self.read(self.write("auth", line))[0][0].user, "r\ufffd\ufffdt")

    def test_forced_year(self):
        line = AUTH.splitlines()[0]
        for date, expected in ((b"Dec 31", 2019), (b"Jan  1", 2019)):
            path = self.write("auth", line.replace(b"Dec 28", date))
            self.assertEqual(self.read(path, year=2019)[0][0].time.year, expected)

    def test_formats_can_be_mixed(self):
        events, _ = self.read(self.write("tout", AUTH + ACCESS))
        self.assertEqual([e.source for e in events], ["ssh", "ssh", "web"])

    def test_gzip_is_recognised_by_content(self):
        for name in ("auth.1.gz", "auth.1"):
            self.assertEqual(len(self.read(self.write(name, gzip.compress(AUTH)))[0]), 2)
        self.assertEqual(len(self.read(self.write("pas-compresse.gz", AUTH))[0]), 2)

    def test_damaged_gzip_keeps_what_was_read(self):
        data = gzip.compress(AUTH)
        for damaged in (data[:-6], data[:-8] + b"\0" * 8, data[:10] + b"\xff" * 20):
            events = []
            with self.assertRaises(reader.LogError):
                for event in reader.read_events(self.write("auth.gz", damaged), tz=UTC):
                    events.append(event)
            self.assertLessEqual(len(events), 2)

    def test_empty_file(self):
        self.assertEqual(self.read(self.write("vide", b""))[0], [])

    def test_missing_file(self):
        with self.assertRaises(reader.LogError):
            self.read(self.dir / "absent")


class CliTest(FileTestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main([str(a) for a in args])
        return code, out.getvalue(), err.getvalue()

    def test_summary(self):
        code, out, _ = self.run_cli("parse", self.write("auth", AUTH), "--utc-offset", "+01:00")
        self.assertEqual(code, 0)
        self.assertIn("3 ligne(s), 2 événement(s), 1 ignorée(s)", out)
        self.assertIn("du 2026-12-28 09:00:00 au 2026-12-28 09:00:09 (UTC)", out)
        self.assertIn("203.0.113.7", out)

    def test_json_output_is_only_json(self):
        code, out, err = self.run_cli("parse", "--json", self.write("auth", AUTH))
        self.assertEqual([json.loads(line)["user"] for line in out.splitlines()], ["root", "imad"])
        self.assertIn("3 ligne(s)", err)

    def test_missing_file_does_not_stop_the_others(self):
        code, out, err = self.run_cli("parse", self.dir / "absent", self.write("auth", AUTH))
        self.assertEqual(code, 2)
        self.assertIn("Erreur", err)
        self.assertIn("2 événement(s)", out)

    def test_bad_options(self):
        for option in ("--utc-offset=1", "--utc-offset=+25:00", "--year=26"):
            with self.assertRaises(SystemExit):
                self.run_cli("parse", "x", option)


if __name__ == "__main__":
    unittest.main()
