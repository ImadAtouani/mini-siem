"""Calculs du tableau de bord, séparés de l'affichage."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from .engine import ORDER
from .store import StoredAlert

# Durées « rondes » d'une barre de la chronologie
STEPS = [*(timedelta(minutes=m) for m in (1, 5, 10, 15, 30)), *(timedelta(hours=h) for h in (1, 2, 3, 6, 12)),
         *(timedelta(days=d) for d in (1, 2, 7, 14, 30, 90, 365, 3650, 365_000))]
MAX_BARS = 30


@dataclass(frozen=True)
class Bar:
    start: datetime
    counts: dict[str, int]   # gravité -> alertes commencées dans cette période

    @property
    def total(self) -> int:
        return sum(self.counts.values())


def severities(alerts: Iterable[StoredAlert]) -> dict[str, int]:
    counts = Counter(alert.severity for alert in alerts)
    return {severity: counts[severity] for severity in ORDER}


def timeline(alerts: list[StoredAlert]) -> tuple[list[Bar], timedelta]:
    """Alertes commencées par période, et durée d'une période. Les périodes vides sont gardées : un
    calme entre deux attaques doit se voir."""
    if not alerts:
        return [], STEPS[0]
    starts = [(datetime.fromisoformat(alert.first).astimezone(timezone.utc), alert.severity)
              for alert in alerts]
    first, last = min(start for start, _ in starts), max(start for start, _ in starts)
    step = next((step for step in STEPS if (last - _floor(first, step)) // step < MAX_BARS), STEPS[-1])
    begin = _floor(first, step)
    number = (last - begin) // step + 1
    counts = [dict.fromkeys(ORDER, 0) for _ in range(number)]
    for start, severity in starts:
        counts[(start - begin) // step][severity] += 1
    return [Bar(begin + step * index, count) for index, count in enumerate(counts)], step


def _floor(time: datetime, step: timedelta) -> datetime:
    """Début de la période qui contient `time`, calé sur des heures rondes."""
    origin = datetime(1, 1, 1, tzinfo=timezone.utc)
    return time - (time - origin) % step


def top_sources(alerts: Iterable[StoredAlert], limit: int = 5) -> list[tuple[str, int, str]]:
    """(source, tentatives, pire gravité) des sources les plus actives."""
    attempts: Counter[str] = Counter()
    worst: dict[str, str] = {}
    for alert in alerts:
        attempts[alert.source] += activity(alert.data)
        worst[alert.source] = min(alert.severity, worst.get(alert.source, alert.severity), key=ORDER.index)
    return [(source, count, worst[source]) for source, count in attempts.most_common(limit)]


def activity(data: dict) -> int:
    """Nombre de tentatives d'une alerte : échecs SSH et requêtes web suspectes."""
    return data.get("failures", 0) + data.get("requests", 0) + sum(
        activity(part) for part in data.get("incidents", ()))
