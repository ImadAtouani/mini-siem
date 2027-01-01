"""Toutes les détections réunies : un seul endroit où envoyer les événements."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import lru_cache

from .correlation import Campaign, LoginCorrelator, correlate
from .detect import Incident, LoginDetector
from .detect_web import WebDetector, WebIncident
from .events import Event
from .mitre import techniques
from .rules import Rules
from .tracker import CRITICAL, HIGH, MEDIUM

ORDER = (CRITICAL, HIGH, MEDIUM)


@dataclass(frozen=True)
class Alert:
    """Incident tel qu'il est présenté, une fois les règles appliquées."""
    incident: Incident | WebIncident | Campaign
    rule: str
    severity: str
    techniques: list[str]   # MITRE ATT&CK

    @property
    def keys(self) -> list[str]:
        """Identité de chaque incident réuni dans l'alerte : la même si on analyse deux fois le même log."""
        return [_key(part) for part in self._parts]

    @property
    def _parts(self) -> list[Incident | WebIncident]:
        return self.incident.incidents if isinstance(self.incident, Campaign) else [self.incident]

    @property
    def facts(self) -> set[str]:
        """Ce que l'alerte affirme, fait par fait. Comparer ces ensembles dit si une alerte apporte du
        nouveau par rapport à une autre, sans qu'un fait grave en cache un autre."""
        facts = {f"severity|{level}" for level in ORDER[ORDER.index(self.severity):]}
        if isinstance(self.incident, Campaign):
            facts |= {f"login|{user}" for user in self.incident.logins}
        for part in self._parts:
            if isinstance(part, WebIncident):
                found = [*(f"sign|{sign}" for sign in part.findings),
                         *(f"tool|{tool}" for tool in part.tools),
                         *(f"exposed|{path}" for path in part.exposed)]
            else:
                found = [f"compromised|{user}" for user in part.compromised]
            facts |= {f"{_key(part)}|{fact}" for fact in ("seen", *found)}
        return facts

    @property
    def progress(self) -> dict[str, list]:
        """Avancement de chaque incident : dernière date, nombre de tentatives, comptes ou réponses."""
        return {_key(part): [part.last.isoformat(), part.requests, part.exposed_more]
                if isinstance(part, WebIncident) else
                [part.last.isoformat(), part.failures, len(part.accounts)] for part in self._parts}

    def to_dict(self) -> dict:
        return {**self.incident.to_dict(), "rule": self.rule, "severity": self.severity,
                "techniques": self.techniques}


def _key(part: Incident | WebIncident) -> str:
    kind = "web" if isinstance(part, WebIncident) else "ssh"
    return f"{kind}|{part.source}|{(part.opened or part.first).isoformat()}"


class Engine:
    def __init__(self, rules: Rules | None = None) -> None:
        self.rules = rules = rules or Rules()
        self.trusted_events = 0    # événements ignorés, car venus d'une source de confiance
        self.logins = LoginDetector(failures=rules.failures, accounts=rules.accounts, window=rules.window)
        self.web = WebDetector(not_found=rules.not_found, sensitive=rules.sensitive_paths,
                               window=rules.window)
        self.correlator = LoginCorrelator(timedelta(hours=rules.correlation_hours))
        self._is_trusted = lru_cache(maxsize=10_000)(self._check_trusted)

    def process(self, event: Event) -> None:
        if self.rules.trusted and self._is_trusted(event.ip):
            self.trusted_events += 1
            return
        self.logins.process(event)
        known = len(self.web.incidents)
        self.web.process(event)
        for incident in self.web.incidents[known:]:
            self.correlator.add_attack(incident)
        self.correlator.process(event)

    @property
    def alerts(self) -> list[Alert]:
        """De la plus grave à la moins grave, puis de la plus ancienne à la plus récente."""
        shown = [incident for incident in self._incidents() if not self._hidden(incident)]
        alerts = [self._alert(incident) for incident in correlate(shown, self.correlator)]
        return sorted(alerts, key=lambda alert: (ORDER.index(alert.severity), alert.incident.first))

    @property
    def hidden(self) -> int:
        """Incidents masqués parce que leur règle est désactivée."""
        return sum(self._hidden(incident) for incident in self._incidents())

    def forget_before(self, now: datetime) -> None:
        """Retire les incidents des sources calmes depuis assez longtemps pour ne plus être corrélées."""
        limit = now - self.correlator.window - self.rules.window
        active = {incident.source for incident in self._incidents() if incident.last >= limit}
        for detector in (self.logins, self.web):
            detector.incidents = [incident for incident in detector.incidents if incident.source in active]
        self.correlator.keep(self.web.incidents)

    def _incidents(self) -> list[Incident | WebIncident]:
        return [*self.logins.incidents, *self.web.incidents]

    def _alert(self, incident: Incident | WebIncident | Campaign) -> Alert:
        rule, severity = incident.rule, incident.severity
        if not isinstance(incident, Campaign) and severity != CRITICAL:
            active = self._active_rules(incident)
            # La plus grave des règles actives ; à égalité, celle qui décrit le mieux l'attaque
            severity = min((self.rules.severity[name] for name in active), key=ORDER.index)
            if rule not in active:
                rule = min(active, key=lambda name: (ORDER.index(self.rules.severity[name]), name))
        return Alert(incident, rule, severity, techniques(incident))

    def _active_rules(self, incident: Incident | WebIncident) -> set[str]:
        return incident.matched_rules - set(self.rules.disabled)

    def _hidden(self, incident: Incident | WebIncident) -> bool:
        # Une attaque qui a abouti est toujours montrée, même si sa règle est désactivée
        succeeded = incident.severity == CRITICAL or (
            isinstance(incident, WebIncident) and self.correlator.logins(incident))
        return not self._active_rules(incident) and not succeeded

    def _check_trusted(self, ip: str) -> bool:
        if not ip:
            return False   # adresse pas sûre : ne jamais lui faire confiance
        address = ipaddress.ip_address(ip)
        return any(address in network for network in self.rules.trusted)
