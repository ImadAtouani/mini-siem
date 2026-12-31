"""Toutes les détections réunies : un seul endroit où envoyer les événements."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from functools import lru_cache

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
    incident: Incident | WebIncident
    severity: str
    techniques: list[str]   # MITRE ATT&CK

    def to_dict(self) -> dict:
        return {**self.incident.to_dict(), "severity": self.severity, "techniques": self.techniques}


class Engine:
    def __init__(self, rules: Rules | None = None) -> None:
        self.rules = rules = rules or Rules()
        self.trusted_events = 0    # événements ignorés, car venus d'une source de confiance
        self.detectors = (
            LoginDetector(failures=rules.failures, accounts=rules.accounts, window=rules.window),
            WebDetector(not_found=rules.not_found, sensitive=rules.sensitive_paths, window=rules.window),
        )
        self._is_trusted = lru_cache(maxsize=10_000)(self._check_trusted)

    def process(self, event: Event) -> None:
        if self.rules.trusted and self._is_trusted(event.ip):
            self.trusted_events += 1
            return
        for detector in self.detectors:
            detector.process(event)

    @property
    def alerts(self) -> list[Alert]:
        """De la plus grave à la moins grave, puis de la plus ancienne à la plus récente."""
        alerts = [self._alert(incident) for incident in self._incidents() if not self._hidden(incident)]
        return sorted(alerts, key=lambda alert: (ORDER.index(alert.severity), alert.incident.first))

    @property
    def hidden(self) -> int:
        """Incidents masqués parce que leur règle est désactivée."""
        return sum(self._hidden(incident) for incident in self._incidents())

    def _incidents(self) -> list[Incident | WebIncident]:
        return [incident for detector in self.detectors for incident in detector.incidents]

    def _alert(self, incident: Incident | WebIncident) -> Alert:
        critical = incident.severity == CRITICAL
        return Alert(incident, CRITICAL if critical else self.rules.severity[incident.rule],
                     techniques(incident))

    def _hidden(self, incident: Incident | WebIncident) -> bool:
        # Une attaque qui a abouti est toujours montrée, même si sa règle est désactivée
        return incident.rule in self.rules.disabled and incident.severity != CRITICAL

    def _check_trusted(self, ip: str) -> bool:
        if not ip:
            return False   # adresse pas sûre : ne jamais lui faire confiance
        address = ipaddress.ip_address(ip)
        return any(address in network for network in self.rules.trusted)
