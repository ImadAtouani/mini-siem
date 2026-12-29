"""Détection des attaques sur les connexions SSH.

Les événements sont traités un par un, dans l'ordre des dates. Pour chaque source, on garde les échecs
récents. Un incident s'ouvre s'il y en a trop, ou s'ils visent trop de comptes différents ;
il dure tant que la source continue, puis se ferme après une fenêtre sans activité. Une attaque de
trois heures donne ainsi une seule alerte, et non des centaines.

Mémoire : avant l'incident, une source ne garde pas plus d'entrées que les seuils ; après, seulement des
totaux. Les sources inactives sont oubliées. Un attaquant ne peut donc pas saturer l'outil.
"""

from __future__ import annotations

import ipaddress
from collections import Counter, deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .events import INVALID_USER, LOGIN_FAILED, LOGIN_SUCCESS, Event

BRUTE_FORCE = "brute_force"                  # beaucoup d'essais par compte
PASSWORD_SPRAYING = "password_spraying"      # quelques essais sur beaucoup de comptes
ACCOUNT_ENUMERATION = "account_enumeration"  # beaucoup de comptes, sans essayer de mot de passe
SPRAYING_ACCOUNTS = 5   # comptes différents dans la fenêtre
SPRAYING_AVERAGE = 3    # essais par compte, en moyenne ; au-delà, c'est du brute-force
HIGH, CRITICAL = "high", "critical"

# Échecs qui ne sont pas des essais de mot de passe. Un client SSH ordinaire présente toutes ses clés
# avant de demander un mot de passe : les compter accuserait des utilisateurs normaux.
NOT_GUESSES = ("publickey", "hostbased", "none", "gssapi-with-mic", "gssapi-keyex")

MAX_ACCOUNTS = 1000   # noms de comptes retenus par incident : l'attaquant peut en inventer à l'infini
MAX_NAME = 100        # caractères retenus d'un nom de compte
CLEANUP_EVERY = 10_000


@dataclass
class Incident:
    source: str                # adresse IPv4, réseau IPv6 /64, ou vide si l'adresse n'est pas sûre
    first: datetime
    last: datetime
    failures: int = 0
    accounts: Counter[str] = field(default_factory=Counter)   # compte visé -> échecs
    compromised: list[str] = field(default_factory=list)      # comptes ouverts pendant l'attaque

    @property
    def rule(self) -> str:
        """Nom de l'attaque, d'après l'ensemble de l'incident. Le choix du nom ne change pas la détection :
        mélanger les deux techniques ne permet pas d'y échapper."""
        if not self.failures:
            return ACCOUNT_ENUMERATION
        accounts = len(self.accounts)
        if accounts >= MAX_ACCOUNTS or (accounts >= SPRAYING_ACCOUNTS
                                        and self.failures <= SPRAYING_AVERAGE * accounts):
            return PASSWORD_SPRAYING
        return BRUTE_FORCE

    @property
    def severity(self) -> str:
        return CRITICAL if self.compromised else HIGH

    def add(self, time: datetime, user: str, failures: int) -> None:
        self.first, self.last = min(self.first, time), max(self.last, time)
        self.failures += failures
        if user in self.accounts or len(self.accounts) < MAX_ACCOUNTS:
            self.accounts[user] += failures

    def to_dict(self) -> dict:
        return {
            "rule": self.rule, "severity": self.severity, "source": self.source,
            "first": self.first.isoformat(), "last": self.last.isoformat(),
            "failures": self.failures, "accounts": dict(self.accounts.most_common()),
            "compromised": self.compromised,
        }


@dataclass
class _Source:
    last: datetime
    recent: deque[tuple[datetime, str, int]] = field(default_factory=deque)   # (date, compte, échecs)
    successes: dict[str, datetime] = field(default_factory=dict)  # compte -> connexion, avant l'incident
    incident: Incident | None = None


class LoginDetector:
    """`process` pour chaque événement ; `incidents` contient tout ce qui a été trouvé jusque-là."""

    def __init__(self, failures: int = 10, accounts: int = SPRAYING_ACCOUNTS,
                 window: timedelta = timedelta(minutes=10)) -> None:
        self.failures = failures
        self.accounts = accounts
        self.window = window
        self.incidents: list[Incident] = []
        self._sources: dict[str, _Source] = {}
        self._processed = 0

    def process(self, event: Event) -> None:
        if event.source != "ssh":
            return
        self._processed += 1
        if self._processed % CLEANUP_EVERY == 0:
            self._forget_inactive(event.time)
        key = source_key(event.ip)
        user = event.user[:MAX_NAME]
        if event.action == LOGIN_FAILED and event.method not in NOT_GUESSES:
            self._attempt(key, event.time, user, event.count)
        elif event.action == INVALID_USER:
            # Un login_failed suit en général pour le même essai : seul le nom du compte compte ici
            self._attempt(key, event.time, user, 0)
        elif event.action == LOGIN_SUCCESS and key:
            source = self._source(key, event.time)
            if source.incident is None:
                # Retenu même sans échec avant : l'attaquant peut réussir au premier essai, puis continuer
                source.last = max(source.last, event.time)
                source.successes[user] = event.time
            elif user not in source.incident.compromised:
                source.incident.compromised.append(user)

    def _source(self, key: str, time: datetime) -> _Source:
        """État de la source, remis à zéro après une fenêtre sans activité."""
        source = self._sources.get(key)
        if source is None or not self._near(source, time):
            source = self._sources[key] = _Source(last=time)
        return source

    def _attempt(self, key: str, time: datetime, user: str, failures: int) -> None:
        source = self._source(key, time)
        source.last = max(source.last, time)
        if source.incident:
            source.incident.add(time, user, failures)
            return
        recent = source.recent
        if not failures:  # un nom répété sans essai ne garde qu'une entrée, la plus récente
            for old in [entry for entry in recent if entry[1:] == (user, 0)]:
                recent.remove(old)
        recent.append((time, user, failures))
        while recent[0][0] < time - self.window:
            recent.popleft()
        if (sum(count for _, _, count in recent) >= self.failures
                or len({name for _, name, _ in recent}) >= self.accounts):
            source.incident = Incident(key, time, time)
            for attempt in recent:
                source.incident.add(*attempt)
            source.incident.compromised = [name for name, success in source.successes.items()
                                           if success >= time - self.window]
            recent.clear()
            source.successes.clear()
            self.incidents.append(source.incident)

    def _near(self, source: _Source, time: datetime) -> bool:
        return abs(time - source.last) <= self.window

    def _forget_inactive(self, now: datetime) -> None:
        self._sources = {key: source for key, source in self._sources.items() if self._near(source, now)}


def source_key(ip: str) -> str:
    """Ce qui identifie un attaquant : son adresse IPv4, ou son réseau /64 en IPv6.

    Un simple abonné IPv6 dispose d'un /64 entier, soit des milliards de milliards d'adresses :
    en changer à chaque essai ne doit pas suffire à rester sous le seuil.
    Les événements sans adresse sûre (vide) sont comptés ensemble.
    """
    if ":" not in ip:
        return ip
    address = ipaddress.IPv6Address(int(ipaddress.IPv6Address(ip)))  # sans l'interface (« %eth0 »)
    return str(ipaddress.ip_network((address, 64), strict=False))


def detect(events: Iterable[Event], **options) -> list[Incident]:
    detector = LoginDetector(**options)
    for event in events:
        detector.process(event)
    return detector.incidents
