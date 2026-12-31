"""Réglages de la détection, lus dans un fichier JSON.

Toute erreur arrête le programme avec un message clair. Un nom mal orthographié qui serait ignoré en
silence laisserait croire qu'une règle est active alors qu'elle ne l'est pas.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

from .detect import ACCOUNT_ENUMERATION, BRUTE_FORCE, PASSWORD_SPRAYING
from .detect_web import WEB_INJECTION, WEB_SCAN
from .tracker import HIGH, MEDIUM

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

DEFAULT_SEVERITY = {BRUTE_FORCE: HIGH, PASSWORD_SPRAYING: HIGH, ACCOUNT_ENUMERATION: HIGH,
                    WEB_SCAN: MEDIUM, WEB_INJECTION: HIGH}
LEVELS = (MEDIUM, HIGH)   # « critical » ne se règle pas : il est réservé aux attaques qui ont abouti
# Nom dans le fichier -> (attribut, maximum). Le minimum est 1.
NUMBERS = {
    ("window_minutes",): ("window_minutes", 1440),
    ("correlation_hours",): ("correlation_hours", 168),
    ("ssh", "failures"): ("failures", 1000),
    ("ssh", "accounts"): ("accounts", 1000),
    ("web", "not_found"): ("not_found", 1000),
    ("web", "sensitive_paths"): ("sensitive_paths", 1000),
}


class RulesError(Exception):
    """Fichier de règles absent, illisible ou incorrect."""


@dataclass(frozen=True)
class Rules:
    window_minutes: int = 10
    correlation_hours: int = 24   # entre une attaque web et une activité SSH de la même source
    failures: int = 10
    accounts: int = 5
    not_found: int = 20
    sensitive_paths: int = 3
    severity: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_SEVERITY))
    disabled: tuple[str, ...] = ()
    trusted: tuple[Network, ...] = ()   # sources ignorées : supervision, scanner interne...

    @property
    def window(self) -> timedelta:
        return timedelta(minutes=self.window_minutes)

    def to_dict(self) -> dict:
        data: dict = {}
        for (section, *name), (attribute, _) in NUMBERS.items():
            target = data.setdefault(section, {}) if name else data
            target[name[0] if name else section] = getattr(self, attribute)
        return {**data, "severity": dict(self.severity), "disabled": list(self.disabled),
                "trusted": [str(network) for network in self.trusted]}


def load(path: str | Path) -> Rules:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"), object_pairs_hook=_no_duplicates)
    except OSError as exc:
        raise RulesError(f"{path} : {exc.strerror or exc}") from exc
    except (ValueError, RecursionError) as exc:   # JSONDecodeError et UnicodeDecodeError en héritent
        raise RulesError(f"{path} : JSON incorrect ({exc})") from exc
    try:
        return parse(data)
    except RulesError as exc:
        raise RulesError(f"{path} : {exc}") from exc


def parse(data: object) -> Rules:
    """Règles par défaut, modifiées par `data`. Un réglage absent garde sa valeur par défaut."""
    known = {name[0] for name in NUMBERS} | {"severity", "disabled", "trusted"}
    data = _section(data, "le fichier", known)
    values: dict = {}
    for section in ("ssh", "web"):
        _section(data.get(section, {}), section, {name[1] for name in NUMBERS if name[0] == section})
    for name, (attribute, maximum) in NUMBERS.items():
        holder = data if len(name) == 1 else data.get(name[0], {})
        if name[-1] in holder:
            number = holder[name[-1]]
            # bool est un int en Python : « true » vaudrait 1
            if not isinstance(number, int) or isinstance(number, bool) or not 1 <= number <= maximum:
                raise RulesError(f"« {'.'.join(name)} » doit être un nombre entier de 1 à {maximum}")
            values[attribute] = number

    severity = _section(data.get("severity", {}), "severity", set(DEFAULT_SEVERITY))
    for rule, level in severity.items():
        if level not in LEVELS:
            raise RulesError(f"« severity.{rule} » doit valoir {' ou '.join(LEVELS)}")
    disabled = _texts(data, "disabled")
    if unknown := set(disabled) - set(DEFAULT_SEVERITY):
        raise RulesError(f"« disabled » : règle inconnue « {min(unknown)} » ({', '.join(DEFAULT_SEVERITY)})")
    try:
        trusted = tuple(ipaddress.ip_network(text) for text in _texts(data, "trusted"))
    except ValueError as exc:
        raise RulesError(f"« trusted » : {exc}") from exc
    return Rules(**values, severity={**DEFAULT_SEVERITY, **severity}, disabled=disabled, trusted=trusted)


def _section(value: object, name: str, known: set[str]) -> dict:
    if not isinstance(value, dict):
        raise RulesError(f"« {name} » doit être un objet JSON")
    if unknown := set(value) - known:
        raise RulesError(f"« {name} » : réglage inconnu « {min(unknown)} » ({', '.join(sorted(known))})")
    return value


def _texts(data: dict, name: str) -> tuple[str, ...]:
    value = data.get(name, [])
    if not isinstance(value, list) or not all(isinstance(text, str) for text in value):
        raise RulesError(f"« {name} » doit être une liste de textes")
    return tuple(dict.fromkeys(value))


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict:
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("un réglage est écrit deux fois")
    return data
