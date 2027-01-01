"""Corrélation : réunir ce qu'une même source fait en SSH et sur le web.

Vus séparément, un scan web moyen et quelques connexions SSH ne disent pas grand-chose. Ensemble, ils
racontent une attaque : l'attaquant trouve un mot de passe dans un fichier du site, puis se connecte en
SSH du premier coup. Aucun échec ne l'annonce, donc la détection SSH seule ne peut pas le voir.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .detect import Incident
from .detect_web import WebIncident
from .events import LOGIN_SUCCESS, Event
from .tracker import CRITICAL, HIGH, SourceTracker, source_key

MULTI_VECTOR = "multi_vector"


@dataclass(frozen=True)
class Campaign:
    """Incidents SSH et web d'une même source, proches dans le temps."""
    incidents: list[Incident | WebIncident]
    logins: list[str]          # comptes ouverts en SSH après le début de l'attaque web

    rule = MULTI_VECTOR

    @property
    def source(self) -> str:
        return self.incidents[0].source

    @property
    def first(self) -> datetime:
        return min(incident.first for incident in self.incidents)

    @property
    def last(self) -> datetime:
        return max(incident.last for incident in self.incidents)

    @property
    def severity(self) -> str:
        if self.logins or any(incident.severity == CRITICAL for incident in self.incidents):
            return CRITICAL
        return HIGH

    def to_dict(self) -> dict:
        return {
            "rule": self.rule, "severity": self.severity, "source": self.source,
            "first": self.first.isoformat(), "last": self.last.isoformat(), "logins": self.logins,
            "incidents": [incident.to_dict() for incident in self.incidents],
        }


@dataclass
class _Logins:
    last: datetime
    accounts: dict[str, datetime] = field(default_factory=dict)   # compte -> dernière connexion


class LoginCorrelator:
    """Retient les connexions SSH réussies des sources qui attaquent aussi le site."""

    def __init__(self, window: timedelta) -> None:
        self.window = window
        self._recent = SourceTracker(window, _Logins)
        self._attacks: dict[str, WebIncident] = {}             # source -> dernière attaque web
        self._logins: dict[int, dict[str, None]] = {}          # attaque -> comptes, dans l'ordre

    def add_attack(self, incident: WebIncident) -> None:
        """À l'ouverture d'un incident web. Une connexion a pu avoir lieu entre la première requête
        suspecte et l'ouverture : on la reprend."""
        self._attacks[incident.source] = incident
        logins = self._logins[id(incident)] = {}
        recent = self._recent.states.get(incident.source)
        if recent:
            logins.update((user, None) for user, time in recent.accounts.items() if time >= incident.first)

    def process(self, event: Event) -> None:
        if event.action != LOGIN_SUCCESS or not event.ip:
            return
        key = source_key(event.ip)
        recent = self._recent.get(key, event.time)
        recent.last = max(recent.last, event.time)
        recent.accounts[event.user] = event.time
        attack = self._attacks.get(key)
        if attack and attack.first <= event.time <= attack.last + self.window:
            self._logins[id(attack)][event.user] = None

    def keep(self, incidents: list[WebIncident]) -> None:
        """Oublie les attaques web qui ne sont plus dans cette liste."""
        kept = {id(incident) for incident in incidents}
        self._attacks = {source: attack for source, attack in self._attacks.items() if id(attack) in kept}
        self._logins = {key: logins for key, logins in self._logins.items() if key in kept}

    def logins(self, incident: WebIncident) -> list[str]:
        return list(self._logins.get(id(incident), ()))


def correlate(incidents: list[Incident | WebIncident], correlator: LoginCorrelator,
              ) -> list[Incident | WebIncident | Campaign]:
    """Remplace par une campagne les incidents d'une même source qui se suivent en SSH et sur le web."""
    by_source: dict[str, list[Incident | WebIncident]] = {}
    for incident in sorted(incidents, key=lambda incident: incident.first):
        by_source.setdefault(incident.source, []).append(incident)

    result: list[Incident | WebIncident | Campaign] = []
    for source, found in by_source.items():
        for group in _close_in_time(found, correlator.window) if source else [found]:
            attacks = [incident for incident in group if isinstance(incident, WebIncident)]
            logins = list(dict.fromkeys(user for attack in attacks for user in correlator.logins(attack)))
            both = 0 < len(attacks) < len(group)
            # Sans adresse sûre, les lignes viennent peut-être d'attaquants différents
            if source and (both or logins):
                result.append(Campaign(group, logins))
            else:
                result += group
    return result


def _close_in_time(incidents: list[Incident | WebIncident], window: timedelta) -> list[list]:
    groups: list[list] = []
    last = None
    for incident in incidents:
        if last is None or incident.first > last + window:
            groups.append([])
            last = incident.last
        groups[-1].append(incident)
        last = max(last, incident.last)
    return groups
