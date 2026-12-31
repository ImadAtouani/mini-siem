"""Toutes les détections réunies : un seul endroit où envoyer les événements."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import timedelta
from functools import lru_cache

from .correlation import MULTI_VECTOR, Campaign, LoginCorrelator, correlate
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
    severity: str
    techniques: list[str]   # MITRE ATT&CK

    def to_dict(self) -> dict:
        return {**self.incident.to_dict(), "severity": self.severity, "techniques": self.techniques}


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

    def _incidents(self) -> list[Incident | WebIncident]:
        return [*self.logins.incidents, *self.web.incidents]

    def _alert(self, incident: Incident | WebIncident | Campaign) -> Alert:
        severity = incident.severity
        if severity != CRITICAL and incident.rule != MULTI_VECTOR:
            severity = self.rules.severity[incident.rule]
        return Alert(incident, severity, techniques(incident))

    def _hidden(self, incident: Incident | WebIncident) -> bool:
        # Une attaque qui a abouti est toujours montrée, même si sa règle est désactivée
        succeeded = incident.severity == CRITICAL or (
            isinstance(incident, WebIncident) and self.correlator.logins(incident))
        return incident.rule in self.rules.disabled and not succeeded

    def _check_trusted(self, ip: str) -> bool:
        if not ip:
            return False   # adresse pas sûre : ne jamais lui faire confiance
        address = ipaddress.ip_address(ip)
        return any(address in network for network in self.rules.trusted)
