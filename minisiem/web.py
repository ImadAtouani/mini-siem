"""Lecture des logs d'accès Apache et Nginx, aux formats « common » et « combined ».

    203.0.113.7 - - [28/Dec/2026:10:00:00 +0100] "GET /index.html HTTP/1.1" 200 512 "referer" "navigateur"

Tout ce qui est entre guillemets vient du client. Les serveurs y échappent les guillemets (\\" pour
Apache, \\x22 pour Nginx) : un champ se termine donc au premier guillemet non échappé, et un
navigateur nommé « " 200 0 " » ne décale pas les champs suivants.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from .events import REQUEST, Event, normalize_ip
from .ssh import MONTHS

QUOTED = r'"((?:[^"\\]|\\.)*)"'
LINE = re.compile(
    r"(?P<ip>\S+) \S+ (?P<user>.*?) "
    r"\[(?P<day>\d{2})/(?P<month>[A-Z][a-z]{2})/(?P<year>\d{4}):(?P<clock>\d{2}:\d{2}:\d{2}) "
    r"(?P<sign>[+-])(?P<hours>\d{2})(?P<minutes>\d{2})\] "
    + QUOTED.replace("(", "(?P<request>", 1) + r" (?P<status>\d{3}) (?P<size>\d{1,18}|-)"
    + "(?: " + QUOTED.replace("(", "(?P<referer>", 1) + " " + QUOTED.replace("(", "(?P<agent>", 1) + ")?",
    re.ASCII | re.DOTALL)
REQUEST_LINE = re.compile(r"(?P<verb>[A-Za-z]+) (?P<path>.*) HTTP/\d(?:\.\d)?", re.ASCII | re.DOTALL)
# Une seule passe : « \\x41 » est une barre oblique échappée suivie de « x41 », pas la lettre A
ESCAPES = re.compile(r"((?:\\x[0-9A-Fa-f]{2})+)|\\(.)", re.DOTALL)
CONTROL = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "v": "\v", "f": "\f"}


def parse_web(line: str) -> Event | None:
    """Requête décrite par la ligne, ou None si ce n'est pas un log d'accès."""
    match = LINE.fullmatch(line)
    if match and normalize_ip(match["ip"]) is None:
        # Format « vhost_combined » d'Apache : le nom du site précède l'adresse
        match = LINE.fullmatch(line.partition(" ")[2])
    if not match:
        return None
    ip, time = normalize_ip(match["ip"]), _time(match)
    if ip is None or time is None:
        return None
    request = unescape(match["request"])
    parts = REQUEST_LINE.fullmatch(request)
    return Event(
        time, "web", REQUEST, ip,
        user="" if match["user"] == "-" else unescape(match["user"]),
        # Requête mal formée (sonde TLS sur le port 80, scanner...) : gardée entière, sans méthode
        method=parts["verb"].upper() if parts else "",
        path=parts["path"] if parts else request,
        status=int(match["status"]),
        size=0 if match["size"] == "-" else int(match["size"]),
        referer=_optional(match["referer"]),
        agent=_optional(match["agent"]),
    )


def unescape(text: str) -> str:
    """Texte envoyé par le client, avant l'échappement fait par le serveur."""
    def replace(match: re.Match) -> str:
        if match[1]:
            return bytes.fromhex(match[1].replace("\\x", "")).decode("utf-8", "replace")
        return CONTROL.get(match[2], match[2])

    return ESCAPES.sub(replace, text) if "\\" in text else text


def _optional(text: str | None) -> str:
    return "" if text in (None, "-") else unescape(text)


def _time(match: re.Match) -> datetime | None:
    offset = timedelta(hours=int(match["hours"]), minutes=int(match["minutes"]))
    hour, minute, second = map(int, match["clock"].split(":"))
    try:
        zone = timezone(-offset if match["sign"] == "-" else offset)
        return datetime(int(match["year"]), MONTHS[match["month"]], int(match["day"]), hour, minute, second,
                        tzinfo=zone).astimezone(timezone.utc)
    except (KeyError, ValueError, OverflowError):
        return None
