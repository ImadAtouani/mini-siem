"""Suivi de l'activité par source, commun à toutes les détections."""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Generic, Protocol, TypeVar

MEDIUM, HIGH, CRITICAL = "medium", "high", "critical"
CLEANUP_EVERY = 10_000


class HasLast(Protocol):
    last: datetime


State = TypeVar("State", bound=HasLast)


class SourceTracker(Generic[State]):
    """État de chaque source, remis à zéro après une fenêtre sans activité.

    Les sources inactives sont oubliées régulièrement : des millions d'adresses vues une seule fois
    ne remplissent pas la mémoire.
    """

    def __init__(self, window: timedelta, create: Callable[[datetime], State]) -> None:
        self.window = window
        self.states: dict[str, State] = {}
        self._create = create
        self._calls = 0

    def get(self, key: str, time: datetime) -> State:
        self._calls += 1
        if self._calls % CLEANUP_EVERY == 0:
            self.states = {k: state for k, state in self.states.items() if self._near(state, time)}
        state = self.states.get(key)
        if state is None or not self._near(state, time):
            state = self.states[key] = self._create(time)
        return state

    def _near(self, state: State, time: datetime) -> bool:
        return abs(time - state.last) <= self.window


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
