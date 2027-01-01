"""Texte des alertes, le même pour la ligne de commande, la base et l'application."""

from __future__ import annotations

from collections.abc import Iterator

from . import mitre
from .correlation import MULTI_VECTOR, Campaign
from .detect import ACCOUNT_ENUMERATION, BRUTE_FORCE, MAX_ACCOUNTS, PASSWORD_SPRAYING, Incident
from .detect_web import NOT_FOUND, SENSITIVE, TOOL, WEB_INJECTION, WEB_SCAN, WebIncident
from .display import safe
from .engine import Alert
from .injection import SQLI, TRAVERSAL, XSS
from .tracker import CRITICAL, HIGH, MEDIUM

RULES = {BRUTE_FORCE: "Brute-force SSH", PASSWORD_SPRAYING: "Password spraying SSH",
         ACCOUNT_ENUMERATION: "Recherche de comptes SSH", WEB_SCAN: "Scan web",
         WEB_INJECTION: "Attaque web", MULTI_VECTOR: "Attaque combinée SSH et web"}
SIGNS = {NOT_FOUND: "pages absentes", SENSITIVE: "chemins sensibles", TOOL: "outil d'attaque",
         SQLI: "injection SQL", XSS: "XSS", TRAVERSAL: "remontée de dossiers"}
SEVERITIES = {MEDIUM: "MOYENNE", HIGH: "ÉLEVÉE", CRITICAL: "CRITIQUE"}
TOP = 5
UNKNOWN_SOURCE = "une adresse inconnue (lignes piégées)"


def title(severity: str, rule: str, source: str) -> str:
    return f"[{SEVERITIES[severity]}] {RULES[rule]} depuis {safe(source) or UNKNOWN_SOURCE}"


def describe(alert: Alert) -> Iterator[str]:
    """Détail de l'alerte, ligne par ligne."""
    incident = alert.incident
    yield f"du {incident.first:%Y-%m-%d %H:%M:%S} au {incident.last:%Y-%m-%d %H:%M:%S} (UTC)"
    if isinstance(incident, Campaign):
        for part in incident.incidents:
            yield f"- {RULES[part.rule]}, à partir de {part.first:%H:%M:%S}"
            yield from (f"  {line}" for line in _details(part))
        if incident.logins:
            yield ("connexion SSH réussie après le début de l'attaque web : "
                   f"{account_names(incident.logins)}. Compte peut-être compromis, à vérifier.")
    else:
        yield from _details(incident)
    names = ", ".join(f"{technique} {mitre.NAMES[technique]}" for technique in alert.techniques)
    yield f"MITRE ATT&CK : {names}"


def _details(incident: Incident | WebIncident) -> Iterator[str]:
    return web_details(incident) if isinstance(incident, WebIncident) else login_details(incident)


def web_details(incident: WebIncident) -> Iterator[str]:
    signs = ", ".join(f"{SIGNS[sign]} ({count})" for sign, count in incident.findings.most_common())
    yield f"{incident.requests} requête(s) suspecte(s) : {signs}"
    if incident.tools:
        yield f"outil(s) : {safe(', '.join(incident.tools))}"
    for sign, paths in incident.samples.items():
        if sign != TOOL:
            yield f"exemples, {SIGNS[sign]} : {safe('  '.join(paths))}"
    if incident.exposed:
        yield (f"fichier sensible donné par le serveur : {safe('  '.join(incident.exposed))}"
               f"{f' et {incident.exposed_more} autre(s) réponse(s)' if incident.exposed_more else ''}. "
               "À vérifier tout de suite.")


def login_details(incident: Incident) -> Iterator[str]:
    top = ", ".join(f"{account_name(user)} ({count})" for user, count in incident.accounts.most_common(TOP))
    more = ", ..." if len(incident.accounts) > TOP else ""
    least = "au moins " if len(incident.accounts) >= MAX_ACCOUNTS else ""
    yield f"{incident.failures} échec(s) sur {least}{len(incident.accounts)} compte(s) : {top}{more}"
    if incident.compromised:
        yield (f"connexion réussie pendant l'attaque : {account_names(incident.compromised)}. "
               "Compte peut-être compromis, à vérifier.")


def account_names(users: list[str]) -> str:
    return ", ".join(account_name(user) for user in users)


def account_name(user: str) -> str:
    return safe(user) or "(vide)"
