"""Correspondance avec MITRE ATT&CK, le catalogue commun des techniques d'attaque.

Donner l'identifiant permet de retrouver la description, les exemples et les parades sur
https://attack.mitre.org, et de comparer avec les alertes d'autres outils.
"""

from __future__ import annotations

from .correlation import Campaign
from .detect import ACCOUNT_ENUMERATION, BRUTE_FORCE, PASSWORD_SPRAYING, Incident
from .detect_web import NOT_FOUND, SENSITIVE, TOOL, WebIncident
from .injection import SQLI, TRAVERSAL, XSS

NAMES = {
    "T1078": "Valid Accounts",
    "T1110.001": "Brute Force: Password Guessing",
    "T1110.003": "Brute Force: Password Spraying",
    "T1189": "Drive-by Compromise",
    "T1190": "Exploit Public-Facing Application",
    "T1552.001": "Unsecured Credentials: Credentials In Files",
    "T1589": "Gather Victim Identity Information",
    "T1595.002": "Active Scanning: Vulnerability Scanning",
    "T1595.003": "Active Scanning: Wordlist Scanning",
}
LOGIN_RULES = {BRUTE_FORCE: "T1110.001", PASSWORD_SPRAYING: "T1110.003", ACCOUNT_ENUMERATION: "T1589"}
WEB_SIGNS = {NOT_FOUND: "T1595.003", SENSITIVE: "T1595.003", TOOL: "T1595.002", SQLI: "T1190",
             TRAVERSAL: "T1190", XSS: "T1189"}


def techniques(incident: Incident | WebIncident | Campaign) -> list[str]:
    """Identifiants des techniques observées, sans doublon."""
    if isinstance(incident, Campaign):
        found = [technique for part in incident.incidents for technique in techniques(part)]
        if incident.logins:
            found.append("T1078")
    elif isinstance(incident, Incident):
        found = [LOGIN_RULES[incident.rule]]
        if incident.compromised:
            found.append("T1078")
    else:
        found = [WEB_SIGNS[sign] for sign in incident.findings]
        if incident.exposed:
            found.append("T1552.001")
    return sorted(set(found))
