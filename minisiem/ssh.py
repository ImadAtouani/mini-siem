"""Lecture des logs du serveur SSH (auth.log, secure).

Deux formats de date existent :
- syslog classique, « Dec 28 10:00:00 » : ni année ni fuseau, il faut les déduire ;
- ISO 8601, « 2026-12-28T10:00:00.123+01:00 » (Debian 12, Ubuntu 24.04 et suivants).

Trois morceaux de la ligne sont choisis par l'attaquant et peuvent imiter « from 9.9.9.9 port 22 ssh2 »
pour faire accuser une autre adresse :
- la méthode de connexion demandée et le nom d'utilisateur, avant la vraie adresse ;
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
LOGIN = re.compile(r"(?P<result>Failed|Accepted) (?P<method>.*?) for (?P<invalid>invalid user )?(?P<rest>.*)",
                   re.ASCII | re.DOTALL)
# « from ADRESSE port N ssh2 », à la fin ou suivi de « : » (clé, certificat, compte Kerberos...)
ADDRESS = re.compile(r" from (?P<ip>\S+) port \d+(?: ssh2)?(?=: |\Z)", re.ASCII)
# Méthodes après lesquelles sshd ajoute la clé, le certificat ou le compte Kerberos
WITH_SUFFIX = ("publickey", "hostbased", "gssapi-with-mic", "gssapi-keyex")
# Méthodes pour lesquelles sshd n'écrit jamais rien après l'adresse
WITHOUT_SUFFIX = re.compile(r"password|none|keyboard-interactive(?:/\S*)?", re.ASCII)
INVALID = re.compile(r"Invalid user (?P<user>.*) from (?P<ip>\S+)(?: port \d+)?", re.ASCII | re.DOTALL)


def parse_ssh(line: str, reference: datetime, tz: tzinfo | None = None) -> Event | None:
    """Événement décrit par la ligne, ou None si elle n'en contient pas.

    `reference` : date (avec fuseau) à laquelle le log était déjà écrit, pour déduire l'année.
    `tz` : fuseau du serveur pour les dates sans fuseau (par défaut, celui de cette machine).
    Si l'adresse n'est pas sûre, l'événement est gardé avec une adresse vide : l'écarter permettrait
    à un attaquant de rendre ses tentatives invisibles en piégeant leurs lignes.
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
        if action == LOGIN_SUCCESS and not (method in WITH_SUFFIX or WITHOUT_SUFFIX.fullmatch(method)):
            # Une méthode inconnue ne réussit jamais : c'est un autre message, dont le texte peut être
            # piégé (« Accepted certificate ID "x for root from 9.9.9.9 port 1 ssh2: ..." »)
            return None
        user, addresses = _split_login(login["rest"], method, known_user=not login["invalid"])
        if not addresses:
            return None  # « Failed to ... for ... » : un autre message de sshd
    elif invalid := INVALID.fullmatch(message):
        action, method, user, addresses = INVALID_USER, "", invalid["user"], [invalid["ip"]]
    else:
        return None
    # Formes uniques, sans doublon, dans l'ordre ; un texte qui n'est pas une adresse est gardé tel quel
    addresses = list(dict.fromkeys(normalize_ip(address) or address for address in addresses))
    ip = normalize_ip(addresses[0]) if len(addresses) == 1 else None
    time = _iso_time(match["iso"]) if match["iso"] else _syslog_time(match, reference, tz)
    if time is None or count < 1:
        return None
    return Event(time, "ssh", action, ip or "", user=user, method=method, count=count,
                 candidates=() if ip else tuple(addresses))


def _split_login(text: str, method: str, known_user: bool) -> tuple[str, list[str]]:
    """Sépare « UTILISATEUR from ADRESSE port N ssh2[: suite] » en (utilisateur, adresses possibles).

    - Méthode sans suite (mot de passe) : c'est la dernière adresse, en fin de ligne.
    - Méthode avec suite (clé) et compte existant : c'est la première, car le nom n'est pas inventé.
      Sauf si la ligne finit par une autre adresse : une vraie suite ne finit jamais ainsi, c'est donc
      le nom de la méthode qui a été piégé (« publickey for root from 9.9.9.9 port 1 ssh2: x »).
    - Dans les autres cas (compte inexistant, méthode inconnue), on ne tranche pas.
    """
    found = list(ADDRESS.finditer(text))
    if WITHOUT_SUFFIX.fullmatch(method):
        found = [match for match in found if match.end() == len(text)]
    elif known_user and method in WITH_SUFFIX and found and found[-1].end() != len(text):
        found = found[:1]
    if not found:
        return text, []
    return text[:found[0].start()], [match["ip"] for match in found]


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
