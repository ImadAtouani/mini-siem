import time
import unittest
from datetime import datetime, timezone

from minisiem.web import parse_web, unescape


def line(request="GET / HTTP/1.1", agent="Mozilla/5.0", ip="203.0.113.7", user="-", referer="-",
         date="28/Dec/2026:10:00:00 +0100", status="200", size="512"):
    return f'{ip} - {user} [{date}] "{request}" {status} {size} "{referer}" "{agent}"'


class WebTest(unittest.TestCase):
    def test_combined(self):
        event = parse_web(line("get /a?b=c d HTTP/1.1", user="imad", referer="https://exemple.fr/"))
        self.assertEqual(event.to_dict(), {
            "time": "2026-12-28T09:00:00+00:00", "source": "web", "action": "request", "ip": "203.0.113.7",
            "user": "imad", "method": "GET", "count": 1, "candidates": (),
            "path": "/a?b=c d", "status": 200, "size": 512,
            "referer": "https://exemple.fr/", "agent": "Mozilla/5.0"})

    def test_common_format_and_empty_size(self):
        event = parse_web('203.0.113.7 - - [28/Dec/2026:10:00:00 -0530] "HEAD / HTTP/1.0" 304 -')
        self.assertEqual((event.size, event.agent, event.referer), (0, "", ""))
        self.assertEqual(event.time, datetime(2026, 12, 28, 15, 30, tzinfo=timezone.utc))

    def test_ipv6_and_virtual_host(self):
        self.assertEqual(parse_web(line(ip="2001:db8::1")).ip, "2001:db8::1")
        self.assertEqual(parse_web("exemple.fr:443 " + line()).ip, "203.0.113.7")
        self.assertEqual(parse_web("exemple.fr:443 " + line(ip="2001:db8::1")).ip, "2001:db8::1")

    def test_client_text_cannot_shift_the_fields(self):
        fake = r'x\" 200 1 \"-\" \"y'
        event = parse_web(line(f"GET /{fake} HTTP/1.1", agent=fake, referer=fake, status="404"))
        self.assertEqual((event.status, event.size), (404, 512))
        self.assertEqual(event.agent, 'x" 200 1 "-" "y')
        # Nom d'utilisateur HTTP qui imite une ligne entière
        user = r'a [01/Jan/2020:00:00:00 +0000] \"GET /faux HTTP/1.1\" 200 1'
        event = parse_web(line("GET /vrai HTTP/1.1", user=user))
        self.assertEqual((event.path, event.time.year), ("/vrai", 2026))

    def test_malformed_requests_are_kept(self):
        event = parse_web(line(r"\x16\x03\x01", status="400"))
        self.assertEqual((event.method, event.path), ("", "\x16\x03\x01"))
        event = parse_web(line("", status="408"))
        self.assertEqual((event.method, event.path), ("", ""))

    def test_other_lines_are_ignored(self):
        for text in ("", "n'importe quoi", line(ip="exemple.fr"), line(date="31/Feb/2026:10:00:00 +0100"),
                     line(date="28/Abc/2026:10:00:00 +0100"), line(date="28/Dec/2026:10:00:00 +9900"),
                     line(status="20"), line() + " suite"):
            self.assertIsNone(parse_web(text), text)

    def test_hostile_line_is_fast(self):
        start = time.perf_counter()
        for text in (line("A" * 200_000), "1.1.1.1 - " + " [" * 100_000, line("\\" * 200_000),
                     "1.1.1.1 - " + "[28/Dec/2026:10:00:00 +0100] \"" * 6_000):
            parse_web(text)
        self.assertLess(time.perf_counter() - start, 5)


class UnescapeTest(unittest.TestCase):
    def test_unescape(self):
        self.assertEqual(unescape(r"\x22\"\\"), '""\\')
        self.assertEqual(unescape(r"\xc3\xa9"), "é")            # UTF-8 sur deux octets
        self.assertEqual(unescape(r"\xff"), "\ufffd")
        self.assertEqual(unescape(r"\\x41"), r"\x41")           # barre échappée, pas la lettre A
        self.assertEqual(unescape("a\\"), "a\\")


if __name__ == "__main__":
    unittest.main()
