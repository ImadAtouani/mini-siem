"""Toutes les détections réunies : un seul endroit où envoyer les événements."""

from __future__ import annotations

from .detect import Incident, LoginDetector
from .detect_web import WebDetector, WebIncident
from .events import Event
from .tracker import CRITICAL, HIGH, MEDIUM

ORDER = (CRITICAL, HIGH, MEDIUM)


class Engine:
    def __init__(self) -> None:
        self.detectors = (LoginDetector(), WebDetector())

    def process(self, event: Event) -> None:
        for detector in self.detectors:
            detector.process(event)

    @property
    def incidents(self) -> list[Incident | WebIncident]:
        """Du plus grave au moins grave, puis du plus ancien au plus récent."""
        found = [incident for detector in self.detectors for incident in detector.incidents]
        return sorted(found, key=lambda incident: (ORDER.index(incident.severity), incident.first))
