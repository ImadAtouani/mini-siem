import contextlib
import gzip
import io
import json
import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from test_rules import ATTACKER, BRUTE_FORCE, START, run, ssh, web
from test_store import TempTestCase

from minisiem import follow
from minisiem.__main__ import main
from minisiem.engine import Engine
from minisiem.follow import LogFollower, Monitor
from minisiem.reader import MAX_LINE, LogError
from minisiem.store import Store, StoreError

NOW = datetime.now(timezone.utc).replace(microsecond=0)


def line(second=0, user="root", result="Failed", ip=ATTACKER, start=NOW):
    time = (start + timedelta(seconds=second)).isoformat()
    return f"{time} srv sshd[1]: {result} password for {user} from {ip} port 1 ssh2\n"


class FollowTestCase(TempTestCase):
    def setUp(self):
        super().setUp()
        self.log = self.dir / "auth"
        self.write("")

    def write(self, text, path=None, mode="a"):
        with open(path or self.log, mode + "b") as file:
            file.write(text.encode())

    def follow(self, **options):
        follower = LogFollower(self.log, **options)
        self.addCleanup(follower.close)
        return follower


class LogFollowerTest(FollowTestCase):
    def users(self, follower):
        return [event.user for event in follower.poll()]

    def test_new_lines_once(self):
        self.write(line(user="a"))
        follower = self.follow()
        self.assertEqual(self.users(follower), ["a"])
        self.assertEqual(self.users(follower), [])
        self.write(line(user="b") + line(user="c"))
        self.assertEqual(self.users(follower), ["b", "c"])

    def test_new_only(self):
        self.write(line(user="a") + line(user="coupee")[:60])
        follower = self.follow(new_only=True)
        self.write(line(user="coupee")[60:] + line(user="b"))
        self.assertEqual(self.users(follower), ["b"])

    def test_line_written_in_two_parts(self):
        follower = self.follow()
        text = line(user="a")
        self.write(text[:40])
        self.assertEqual(self.users(follower), [])
        self.write(text[40:])
        self.assertEqual(self.users(follower), ["a"])
        self.assertEqual(follower.stats.lines, 1)

    def test_too_long_line_in_several_parts(self):
        follower = self.follow()
        for _ in range(3):
            self.write("A" * (MAX_LINE - 10))
            self.assertEqual(self.users(follower), [])
        self.write("fin\n" + line(user="b"))
        self.assertEqual(self.users(follower), ["b"])
        self.assertEqual(follower.stats.too_long, 1)

    def test_rotation_by_renaming(self):
        self.write(line(user="a"))
        follower = self.follow()
        self.assertEqual(self.users(follower), ["a"])
        os.rename(self.log, self.dir / "auth.1")
        self.assertEqual(self.users(follower), [])   # le nouveau fichier n'existe pas encore
        self.write(line(user="b"))
        self.assertEqual(self.users(follower), ["b"])
        self.write(line(user="c"))
        self.assertEqual(self.users(follower), ["c"])

    @unittest.skipUnless(follow.KEEP_OPEN, "le fichier ne reste pas ouvert sous Windows")
    def test_server_still_writes_to_the_renamed_file(self):
        follower = self.follow()
        old = self.dir / "auth.1"
        self.write(line(user="avant"))
        os.rename(self.log, old)
        self.write(line(user="nouveau"))
        self.assertEqual(self.users(follower), ["avant", "nouveau"])
        self.write(line(user="retard"), old)
        self.assertEqual(self.users(follower), ["retard"])
        self.write(line(user="sans fin").rstrip("\n"), old)
        found = [user for _ in range(follow.RETIRED_ROUNDS + 2) for user in self.users(follower)]
        self.assertEqual(found, ["sans fin"])
        self.assertIsNone(follower._retired)

    def test_rotation_by_emptying(self):
        self.write(line(user="a") * 3)
        follower = self.follow()
        self.assertEqual(len(self.users(follower)), 3)
        self.write(line(1, user="b"), mode="w")
        self.assertEqual(self.users(follower), ["b"])
        # Vidé puis rempli au-delà de l'ancienne position entre deux lectures
        self.write(line(2, user="c") * 9, mode="w")
        self.assertEqual(self.users(follower), ["c"] * 9)

    def test_refused_files(self):
        self.write("", mode="w")
        (self.dir / "a.gz").write_bytes(gzip.compress(b"x"))
        for name in ("absent", "a.gz", "."):
            with self.assertRaises(LogError):
                LogFollower(self.dir / name)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "pas de tube nommé sur ce système")
    def test_pipe_does_not_block(self):
        os.mkfifo(self.dir / "tube")
        with self.assertRaises(LogError):
            LogFollower(self.dir / "tube")


class MonitorTest(FollowTestCase):
    def setUp(self):
        super().setUp()
        self.alerts, self.errors = [], []

    def monitor(self, store=None, *others):
        return Monitor([self.follow(), *others], Engine(), lambda a: self.alerts.append((a.rule, a.severity)),
                       self.errors.append, store)

    def test_alert_once_then_again_if_worse(self):
        monitor = self.monitor()
        self.write("".join(line(i) for i in range(9)))
        monitor.step()
        self.assertEqual(self.alerts, [])
        self.write(line(9))
        monitor.step()
        self.write("".join(line(i) for i in range(10, 30)))
        monitor.step()
        self.assertEqual(self.alerts, [("brute_force", "high")])
        self.write(line(31, result="Accepted"))
        monitor.step()
        self.write(line(32, user="bob", result="Accepted"))   # même gravité, mais un compte de plus
        monitor.step()
        self.assertEqual(self.alerts[1:], [("brute_force", "critical")] * 2)

    def test_two_logs_are_correlated(self):
        access = self.dir / "access"
        moment = NOW.strftime("%d/%b/%Y:%H:%M:%S +0000")
        self.write(f'{ATTACKER} - - [{moment}] "GET /.env HTTP/1.1" 200 50 "-" "-"\n', access)
        follower = LogFollower(access)
        self.addCleanup(follower.close)
        monitor = self.monitor(None, follower)
        monitor.step()
        self.write(line(60, user="deploy", result="Accepted"))
        monitor.step()
        self.assertEqual(self.alerts, [("web_scan", "critical"), ("multi_vector", "critical")])

    def test_store_failure_is_retried(self):
        self.write("".join(line(i) for i in range(10)))
        with Store(self.path) as store:
            monitor = self.monitor(store)
            with mock.patch.object(store, "save", side_effect=StoreError("base occupée")):
                monitor.step()
                monitor.step()
            self.assertEqual(self.errors, ["base occupée"])   # une seule fois
            monitor.step()   # aucun événement nouveau, mais l'enregistrement est rattrapé
            self.assertEqual(len(store.alerts()), 1)

    def test_unreadable_log_does_not_stop_the_others(self):
        broken = mock.Mock()
        broken.poll.side_effect = LogError("accès refusé")
        monitor = self.monitor(None, broken)
        self.write("".join(line(i) for i in range(10)))
        monitor.step()
        monitor.step()
        self.assertEqual((len(self.alerts), self.errors), (1, ["accès refusé"]))

    def test_old_attacks_are_forgotten(self):
        monitor = self.monitor()
        old = NOW - timedelta(days=10)
        self.write("".join(line(i, start=old) for i in range(10)))
        monitor.step()
        self.assertEqual(len(monitor.engine.alerts), 1)
        self.write(line(0, ip="192.0.2.4"))
        monitor.step()
        self.assertEqual((monitor.engine.alerts, monitor._shown), ([], {}))
        self.assertEqual(len(self.alerts), 1)


class ForgetTest(unittest.TestCase):
    def test_active_source_keeps_its_history(self):
        later = [ssh(20 * 3600 + i) for i in range(10)]
        engine = run([web(path="/.env"), *BRUTE_FORCE, *later])
        engine.forget_before(START + timedelta(hours=30))
        self.assertEqual(len(engine.alerts[0].keys), 3)
        engine.forget_before(START + timedelta(hours=50))
        self.assertEqual((engine.alerts, engine.correlator._attacks, engine.correlator._logins), ([], {}, {}))


class WatchCommandTest(FollowTestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["watch", *map(str, args)])
        return code, out.getvalue(), err.getvalue()

    def test_watch(self):
        self.write("".join(line(i) for i in range(10)))
        code, out, err = self.run_cli(self.log, "--count", "1", "--db", self.path)
        self.assertEqual(code, 0)
        self.assertIn("[ÉLEVÉE] Brute-force SSH", out)
        self.assertIn("Surveillance de 1 log(s)", err)
        with Store(self.path) as store:
            self.assertEqual(len(store.alerts()), 1)
        _, out, _ = self.run_cli(self.log, "--count", "1", "--json")
        self.assertEqual(json.loads(out)["rule"], "brute_force")
        self.assertEqual(self.run_cli(self.log, "--count", "1", "--new-only")[1], "")

    def test_ctrl_c(self):
        with mock.patch("minisiem.__main__.time.sleep", side_effect=KeyboardInterrupt):
            code, _, err = self.run_cli(self.log)
        self.assertEqual((code, "arrêtée" in err), (0, True))

    def test_errors(self):
        self.assertEqual(self.run_cli(self.dir / "absent", "--count", "1")[0], 2)
        for interval in ("0", "nan", "x", "-1"):
            with self.assertRaises(SystemExit):
                self.run_cli(self.log, f"--interval={interval}")


if __name__ == "__main__":
    unittest.main()
