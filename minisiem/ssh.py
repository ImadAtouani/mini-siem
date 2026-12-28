"""Lecture des logs du serveur SSH (auth.log, secure).

Deux formats de date existent :
- syslog classique, « Dec 28 10:00:00 » : ni année ni fuseau, il faut les déduire ;
- ISO 8601, « 2026-12-28T10:00:00.123+01:00 » (Debian 12, Ubuntu 24.04 et suivants).

Deux morceaux de la ligne sont choisis par l'attaquant et peuvent imiter « from 9.9.9.9 port 22 ssh2 »
pour faire accuser une autre adresse :
- le nom d'utilisateur, avant la vraie adresse ;
- avec une clé, la fin de la ligne (identifiant d'un certificat, qu'il peut signer lui-même), après.
Voir _split_login pour la façon de retrouver la bonne.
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
LOGIN = re.compile(r"(?P<result>Failed|Accepted) (?P<method>\S+) for (?P<invalid>invalid user )?(?P<rest>.*)",
                   re.ASCII | re.DOTALL)
PLAIN_END = re.compile(r"(?P<user>.*) from (?P<ip>\S+) port \d+(?: ssh2)?", re.ASCII | re.DOTALL)
# Suite ajoutée quand une clé est présentée : « ssh2: ED25519 SHA256:... », puis éventuellement un certificat
KEY_END = re.compile(r" from (?P<ip>\S+) port \d+ ssh2: [A-Z0-9-]+ "
                     r"(?:SHA256:[A-Za-z0-9+/=]+|(?:MD5:)?[0-9a-f]{2}(?::[0-9a-f]{2}){15})(?=[ ,]|\Z)",
                     re.ASCII)
KEY_METHODS = ("publickey", "hostbased")
INVALID = re.compile(r"Invalid user (?P<user>.*) from (?P<ip>\S+)(?: port \d+)?", re.ASCII | re.DOTALL)


class AmbiguousLine(ValueError):
    """Ligne où deux adresses différentes sont possibles : l'une des deux est un faux."""


def parse_ssh(line: str, reference: datetime, tz: tzinfo | None = None) -> Event | None:
    """Événement décrit par la ligne, ou None si elle n'en contient pas.

    `reference` : date (avec fuseau) à laquelle le log était déjà écrit, pour déduire l'année.
    `tz` : fuseau du serveur pour les dates sans fuseau (par défaut, celui de cette machine).
    Lève AmbiguousLine s'il est impossible de savoir quelle adresse est la vraie.
    """
    match = LINE.fullmatch(line)
    if not match:
        return None
    message, count = match["message"], 1
    if repeated := REPEATED.fullmatch(message):
        count, message = int(repeated[1]), repeated[2]

    if login := LOGIN.fullmatch(message):
        action = LOGIN_SUCCESS if login["result"] == "Accepted" else LOGIN_FAILED
        method = login["method"]
        user, address = _split_login(login["rest"], method, known_user=not login["invalid"])
    elif invalid := INVALID.fullmatch(message):
        action, method, user, address = INVALID_USER, "", invalid["user"], invalid["ip"]
    else:
        return None
    ip = normalize_ip(address)
    time = _iso_time(match["iso"]) if match["iso"] else _syslog_time(match, reference, tz)
    if ip is None or time is None or count < 1:
        return None
    return Event(time, "ssh", action, ip, user=user, method=method, count=count)


def _split_login(text: str, method: str, known_user: bool) -> tuple[str, str]:
    """Sépare « UTILISATEUR from ADRESSE port N ssh2[: clé...] » en (utilisateur, adresse).

    Sans clé, rien ne suit l'adresse : c'est la dernière. Avec une clé, plusieurs découpages sont
    possibles. Si le compte existe, son nom n'a pas été inventé par l'attaquant : c'est la première.
    Si le compte n'existe pas, le nom et la fin peuvent être piégés tous les deux : on ne tranche pas.
    """
    plain = PLAIN_END.fullmatch(text)
    found = [(plain["user"], plain["ip"])] if plain else []
    if method in KEY_METHODS:
        found = [(text[:m.start()], m["ip"]) for m in KEY_END.finditer(text)] + found
        if not known_user and len({normalize_ip(ip) for _, ip in found}) > 1:
            raise AmbiguousLine(text)
    return found[0] if found else ("", "")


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
