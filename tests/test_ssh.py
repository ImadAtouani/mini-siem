import unittest
from datetime import datetime, timedelta, timezone

from minisiem.events import normalize_ip
from minisiem.ssh import parse_ssh

UTC = timezone.utc
NOW = datetime(2026, 12, 28, 12, 0, tzinfo=UTC)


def parse(message, reference=NOW, date="Dec 28 10:00:00", program="sshd[812]", tz=UTC):
    return parse_ssh(f"{date} srv {program}: {message}", reference, tz)


class MessageTest(unittest.TestCase):
    def check(self, message, action, user, ip, method="", count=1):
        event = parse(message)
        self.assertIsNotNone(event, message)
        self.assertEqual((event.source, event.action, event.user, event.ip, event.method, event.count),
                         ("ssh", action, user, ip, method, count))

    def check_unsure(self, message, *candidates):
        event = parse(message)
        self.assertEqual((event.action, event.ip, event.candidates), ("login_failed", "", candidates))

    def test_messages(self):
        self.check("Failed password for root from 203.0.113.7 port 4242 ssh2",
                   "login_failed", "root", "203.0.113.7", "password")
        self.check("Failed password for invalid user admin from 203.0.113.7 port 4242 ssh2",
                   "login_failed", "admin", "203.0.113.7", "password")
        self.check("Failed none for invalid user  from 203.0.113.7 port 4242 ssh2",
                   "login_failed", "", "203.0.113.7", "none")
        self.check("Accepted publickey for imad from 2001:db8::1 port 4242 ssh2: ED25519 SHA256:abc",
                   "login_success", "imad", "2001:db8::1", "publickey")
        self.check("Invalid user test from 203.0.113.7 port 4242", "invalid_user", "test", "203.0.113.7")
        self.check("Invalid user test from 203.0.113.7", "invalid_user", "test", "203.0.113.7")

    def test_repeated_message_counts_every_attempt(self):
        self.check("message repeated 5 times: [ Failed password for root from 203.0.113.7 port 22 ssh2]",
                   "login_failed", "root", "203.0.113.7", "password", count=5)

    def test_user_name_cannot_forge_the_address(self):
        # L'attaquant (203.0.113.7) choisit un nom qui imite la fin de la ligne pour accuser 198.51.100.9
        for name in ("root from 198.51.100.9 port 22 ssh2", "root from 198.51.100.9 port 22 ssh2: x"):
            self.check(f"Failed password for invalid user {name} from 203.0.113.7 port 4242 ssh2",
                       "login_failed", name, "203.0.113.7", "password")
            self.check(f"Invalid user {name} from 203.0.113.7 port 4242",
                       "invalid_user", name, "203.0.113.7")

    def test_certificate_cannot_forge_the_address(self):
        # L'identifiant d'un certificat est écrit après la vraie adresse, et l'attaquant le choisit
        for forged in ("198.51.100.9", "pas-une-adresse"):
            identifier = f"x from {forged} port 1 ssh2: RSA SHA256:abc"
            end = f"ssh2: RSA-CERT SHA256:abc ID {identifier} (serial 0) CA RSA SHA256:def"
            self.check(f"Failed publickey for root from 203.0.113.7 port 4242 {end}",
                       "login_failed", "root", "203.0.113.7", "publickey")
            self.check_unsure(f"Failed publickey for invalid user x from 203.0.113.7 port 4242 {end}",
                              "203.0.113.7", forged)

    def test_old_certificate_format(self):
        end = "ssh2: RSA-CERT ID x from 198.51.100.9 port 1 ssh2: y (serial 0) CA RSA SHA256:def"
        self.check(f"Failed publickey for root from 203.0.113.7 port 1 {end}",
                   "login_failed", "root", "203.0.113.7", "publickey")
        self.check_unsure(f"Failed publickey for invalid user x from 203.0.113.7 port 1 {end}",
                          "203.0.113.7", "198.51.100.9")

    def test_kerberos(self):
        self.check("Accepted gssapi-with-mic for imad from 203.0.113.7 port 1 ssh2: imad@EXEMPLE.FR",
                   "login_success", "imad", "203.0.113.7", "gssapi-with-mic")

    def test_same_address_twice_is_not_ambiguous(self):
        self.check("Failed publickey for invalid user x from 203.0.113.7 port 9 ssh2: RSA-CERT ID "
                   "y from ::ffff:203.0.113.7 port 1 ssh2: z",
                   "login_failed", "x", "203.0.113.7", "publickey")

    def test_attempt_without_usable_address_is_kept(self):
        self.check_unsure("Failed password for root from UNKNOWN port 65535 ssh2", "UNKNOWN")

    def test_method_name_cannot_forge_the_address(self):
        # Le client envoie aussi le nom de la méthode, que sshd recopie tel quel
        for user in ("root", "invalid user x"):
            for method in ("publickey", "inconnue", "a b", ""):
                self.check_unsure(f"Failed {method} for root from 198.51.100.9 port 1 ssh2: x for {user} "
                                  "from 203.0.113.7 port 1 ssh2", "198.51.100.9", "203.0.113.7")
            event = parse(f"Failed password for root from 198.51.100.9 port 1 ssh2: x for {user} "
                          "from 203.0.113.7 port 1 ssh2")
            self.assertEqual(event.ip, "203.0.113.7")

    def test_certificate_message_is_not_a_login(self):
        for end in ("", ": x"):
            forged = 'ID "x for root from 198.51.100.9 port 1 ssh2' + end
            self.assertIsNone(parse(f"Accepted certificate {forged}"))
        for method in ("password", "none", "keyboard-interactive/pam", "publickey", "hostbased",
                       "gssapi-with-mic", "gssapi-keyex"):
            self.check(f"Accepted {method} for imad from 203.0.113.7 port 1 ssh2",
                       "login_success", "imad", "203.0.113.7", method)

    def test_strange_method_names_are_kept(self):
        for method in ("", " ", "a b", "inconnue"):
            self.check(f"Failed {method} for root from 203.0.113.7 port 1 ssh2",
                       "login_failed", "root", "203.0.113.7", method)

    def test_key_suffixes(self):
        md5 = ":".join(["4f"] * 16)
        for end in ("", ": ED25519-SK SHA256:a+/b", f": RSA {md5}", f": RSA MD5:{md5}",
                    ": RSA-CERT SHA256:abc ID imad@pc (serial 7) CA ED25519 SHA256:def",
                    ': RSA SHA256:abc, client user "x", client host "y"'):
            method = "hostbased" if "client" in end else "publickey"
            for prefix in ("", "invalid user "):
                self.check(f"Failed {method} for {prefix}imad from 203.0.113.7 port 1 ssh2{end}",
                           "login_failed", "imad", "203.0.113.7", method)

    def test_forged_name_with_a_key(self):
        name = "root from 198.51.100.9 port 22 ssh2: RSA SHA256:abc"
        for end in ("", ": RSA SHA256:def"):
            self.check_unsure(f"Failed publickey for invalid user {name} from 203.0.113.7 port 1 ssh2{end}",
                              "198.51.100.9", "203.0.113.7")
        # Même nom sans clé : rien ne suit la vraie adresse, pas d'ambiguïté
        self.check(f"Failed password for invalid user {name} from 203.0.113.7 port 1 ssh2",
                   "login_failed", name, "203.0.113.7", "password")

    def test_other_lines_are_ignored(self):
        for message in ("Failed to open the file for reading", "Server listening on 0.0.0.0 port 22.", "",
                        "Connection closed by invalid user x 203.0.113.7 port 1 [preauth]",
                        "message repeated 0 times: [ Failed password for root from 203.0.113.7 port 1 ssh2]"):
            self.assertIsNone(parse(message), message)
        self.assertIsNone(parse("Accepted password for root from 203.0.113.7 port 1 ssh2", program="cron[1]"))
        self.assertIsNone(parse_ssh("n'importe quoi", NOW))

    def test_recent_openssh_program_name(self):
        self.assertIsNotNone(parse("Failed password for root from 203.0.113.7 port 1 ssh2",
                                   program="sshd-session[99]"))


class DateTest(unittest.TestCase):
    def time(self, date, reference=NOW, tz=UTC):
        event = parse("Failed password for root from 203.0.113.7 port 1 ssh2", reference, date, tz=tz)
        return event and event.time

    def test_iso(self):
        expected = datetime(2026, 12, 28, 9, 0, 0, 123400, tzinfo=UTC)
        self.assertEqual(self.time("2026-12-28T10:00:00.1234+01:00"), expected)
        self.assertEqual(self.time("2026-12-28T09:00:00.123400Z"), expected)
        self.assertIsNone(self.time("2026-13-28T09:00:00Z"))

    def test_year_is_deduced(self):
        january = datetime(2027, 1, 2, tzinfo=UTC)
        self.assertEqual(self.time("Dec 31 23:59:59", january).year, 2026)
        self.assertEqual(self.time("Jan  1 00:00:01", january).year, 2027)

    def test_leap_day_and_invalid_dates(self):
        self.assertEqual(self.time("Feb 29 10:00:00"), datetime(2024, 2, 29, 10, tzinfo=UTC))
        for date in ("Feb 30 10:00:00", "Xyz 10 10:00:00", "Dec 10 25:00:00"):
            self.assertIsNone(self.time(date), date)

    def test_server_time_zone(self):
        self.assertEqual(self.time("Dec 28 10:00:00", tz=timezone(timedelta(hours=1))),
                         datetime(2026, 12, 28, 9, tzinfo=UTC))


class NormalizeIpTest(unittest.TestCase):
    def test_one_form_per_address(self):
        self.assertEqual(normalize_ip("::ffff:203.0.113.7"), "203.0.113.7")
        self.assertEqual(normalize_ip("2001:DB8:0:0::1"), "2001:db8::1")
        self.assertIsNone(normalize_ip("exemple.fr"))


if __name__ == "__main__":
    unittest.main()
