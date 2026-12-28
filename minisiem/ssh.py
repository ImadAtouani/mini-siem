"""Lecture des logs du serveur SSH (auth.log, secure).

Deux formats de date existent :
- syslog classique, « Dec 28 10:00:00 » : ni année ni fuseau, il faut les déduire ;
- ISO 8601, « 2026-12-28T10:00:00.123+01:00 » (Debian 12, Ubuntu 24.04 et suivants).

Le nom d'utilisateur est choisi par l'attaquant. Il peut contenir des espaces et imiter la suite de la
ligne : « root from 9.9.9.9 port 22 ssh2 ». Les expressions prennent donc le nom le plus long
possible : l'adresse retenue est toujours la dernière, celle que sshd a écrite lui-même.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone, tzinfo

from .events import INVALID_USER, LOGIN_FAILED, LOGIN_SUCCESS, Event, normalize_ip

MONTHS = {name: number for number, name in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1)}

# OpenSSH 9.8 a déplacé les connexions dans un programme séparé, sshd-session
LINE = re.compile(
    r"(?:(?P<month>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) (?P<clock>\d{2}:\d{2}:\d{2})"
    r"|(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})))"
    r" \S+ sshd(?:-session|-auth)?(?:\[\d+\])?: (?P<message>.*)", re.ASCII | re.DOTALL)
REPEATED = re.compile(r"message repeated (\d{1,6}) times: \[ (.*)\]", re.ASCII | re.DOTALL)
LOGIN = re.compile(r"(?P<result>Failed|Accepted) (?P<method>\S+) for (?P<invalid>invalid user )?"
                   r"(?P<user>.*) from (?P<ip>\S+) port \d+(?: ssh2)?(?:: .*)?", re.ASCII | re.DOTALL)
INVALID = re.compile(r"Invalid user (?P<user>.*) from (?P<ip>\S+)(?: port \d+)?", re.ASCII | re.DOTALL)


def parse_ssh(line: str, reference: datetime, tz: tzinfo | None = None) -> Event | None:
    """Événement décrit par la ligne, ou None si elle n'en contient pas.

    `reference` : date (avec fuseau) à laquelle le log était déjà écrit, pour déduire l'année.
    `tz` : fuseau du serveur pour les dates sans fuseau (par défaut, celui de cette machine).
    """
    match = LINE.fullmatch(line)
    if not match:
        return None
    message, count = match["message"], 1
    if repeated := REPEATED.fullmatch(message):
        count, message = int(repeated[1]), repeated[2]

    if login := LOGIN.fullmatch(message):
        action = LOGIN_SUCCESS if login["result"] == "Accepted" else LOGIN_FAILED
        found, method = login, login["method"]
    elif invalid := INVALID.fullmatch(message):
        action, found, method = INVALID_USER, invalid, ""
    else:
        return None
    ip = normalize_ip(found["ip"])
    time = _iso_time(match["iso"]) if match["iso"] else _syslog_time(match, reference, tz)
    if ip is None or time is None or count < 1:
        return None
    return Event(time, "ssh", action, ip, user=found["user"], method=method, count=count)


def _iso_time(text: str) -> datetime | None:
    # Python 3.10 n'accepte que 3 ou 6 décimales, et pas « Z »
    text = re.sub(r"\.(\d+)", lambda m: "." + m[1][:6].ljust(6, "0"), text.replace("Z", "+00:00"))
    try:
        return datetime.fromisoformat(text).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def _syslog_time(match: re.Match, reference: datetime, tz: tzinfo | None) -> datetime | None:
    """Année la plus récente qui ne place pas la ligne après `reference`.

    Un log lu en janvier contient souvent des lignes de décembre : prendre l'année en cours les
    mettrait onze mois dans le futur. Une journée de marge couvre les écarts de fuseau et d'horloge.
    """
    month = MONTHS.get(match["month"])
    if month is None:
        return None
    hour, minute, second = map(int, match["clock"].split(":"))
    for year in range(reference.year + 1, reference.year - 9, -1):  # 8 ans : le pire cas d'un 29 février
        try:
            naive = datetime(year, month, int(match["day"]), hour, minute, second)
            time = (naive.replace(tzinfo=tz) if tz else naive.astimezone()).astimezone(timezone.utc)
        except (ValueError, OverflowError, OSError):
            continue
        if time <= reference + timedelta(days=1):
            return time
    return None
