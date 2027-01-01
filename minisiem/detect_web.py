"""Détection des attaques dans les logs d'accès web.

Pour chaque source, on cherche d'abord les signes d'un scan :
- beaucoup de pages absentes différentes : l'attaquant devine des adresses ;
- des chemins sensibles : fichiers de secrets (/.env, /.git/config) ou interfaces d'administration ;
- un outil d'attaque qui donne son nom dans l'en-tête User-Agent.

Et des attaques visant l'application : injections SQL, XSS, remontées de dossiers (injection.py).

Comme pour SSH, une source ne donne qu'un incident tant qu'elle continue.
"""

from __future__ import annotations

import re
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from urllib.parse import unquote

from .events import REQUEST, Event
from .injection import SQLI, TRAVERSAL, XSS, excerpt, find_injections
from .tracker import CRITICAL, HIGH, MEDIUM, SourceTracker, source_key

WEB_SCAN, WEB_INJECTION = "web_scan", "web_injection"
INJECTIONS = (SQLI, XSS, TRAVERSAL)

# Signes relevés sur une requête
NOT_FOUND, SENSITIVE, TOOL = "not_found", "sensitive_path", "tool"

MAX_SAMPLES = 5       # exemples gardés par signe
MAX_EXPOSED = 20
MAX_TEXT = 200        # caractères gardés d'une URL
MAX_DECODING = 5      # « %252e » : un point encodé deux fois
MAX_FORMS = 100       # lectures examinées pour un même chemin

# Fichiers qui ne devraient jamais être servis : une réponse 200 est grave, même sans scan
SECRETS = re.compile(
    r"/(?:\.env(?:[._-][\w.-]{1,30})?|\.git(?:/(?:config|head|index|logs/.{1,60}))?|\.svn/(?:entries|wc\.db)"
    r"|\.aws/(?:credentials|config)|\.ssh/[\w.-]{1,40}|id_(?:rsa|dsa|ecdsa|ed25519)|\.htpasswd|\.npmrc"
    r"|\.docker/config\.json|wp-config\.php[._~-][\w.~-]{0,30}|(?:config|settings)\.php\.(?:bak|old|save)"
    r"|[\w-]{1,60}\.sql(?:\.gz|\.zip)?|(?:backup|site|www|dump|db|database)\.(?:zip|tar|tar\.gz|tgz|rar|7z)"
    r"|actuator/(?:env|heapdump)|credentials\.json|web\.config)/?\Z")
# Pages normales sur certains sites : suspectes seulement si elles n'existent pas sur celui-ci
PANELS = re.compile(
    r"/(?:wp-login\.php|wp-admin|wp-includes|xmlrpc\.php|phpmyadmin|pma|adminer(?:\.php)?|administrator"
    r"|manager/html|cgi-bin|phpinfo\.php|info\.php|shell\.php|vendor/phpunit|solr/admin|hnap1|boaform"
    r"|_ignition|telescope|actuator|server-status|console/login)(?:/|\Z)")
TOOLS = re.compile(
    r"\b(sqlmap|nikto|nmap scripting engine|masscan|zgrab|gobuster|dirbuster|dirb|feroxbuster|ffuf"
    r"|fuzz faster u fool|wfuzz|wpscan|nuclei|acunetix|nessus|openvas|netsparker|arachni|whatweb|hydra"
    r"|havij|jorgee|commix|xsstrike)\b", re.IGNORECASE)


@dataclass
class WebIncident:
    source: str
    first: datetime
    last: datetime
    requests: int = 0                                          # requêtes suspectes
    findings: Counter[str] = field(default_factory=Counter)    # signe -> requêtes
    samples: dict[str, list[str]] = field(default_factory=dict)
    tools: list[str] = field(default_factory=list)
    exposed: list[str] = field(default_factory=list)           # fichiers sensibles que le serveur a donnés
    exposed_more: int = 0                                      # réponses au-delà de MAX_EXPOSED fichiers
    opened: datetime | None = None                             # début à l'ouverture, ne change plus
    limits: dict[str, int] = field(default_factory=dict)       # seuils d'un scan : signe -> requêtes

    @property
    def rule(self) -> str:
        return WEB_INJECTION if self._injected else WEB_SCAN

    @property
    def matched_rules(self) -> set[str]:
        """Toutes les règles dont le seuil est atteint : une injection ajoutée à un scan change le nom de
        l'alerte, mais le scan reste un scan."""
        matched = {self.rule}
        if self.tools or any(self.findings[sign] >= limit for sign, limit in self.limits.items()):
            matched.add(WEB_SCAN)
        return matched

    @property
    def _injected(self) -> bool:
        return any(sign in self.findings for sign in INJECTIONS)

    @property
    def severity(self) -> str:
        return CRITICAL if self.exposed else HIGH if self._injected else MEDIUM

    def add(self, request: _Request) -> None:
        self.first, self.last = min(self.first, request.time), max(self.last, request.time)
        self.requests += 1
        for sign in request.signs:
            self.findings[sign] += 1
            samples = self.samples.setdefault(sign, [])
            if len(samples) < MAX_SAMPLES and request.path not in samples:
                samples.append(request.path)
        if request.tool and request.tool not in self.tools:
            self.tools.append(request.tool)
        if request.exposed and request.exposed not in self.exposed:
            if len(self.exposed) < MAX_EXPOSED:
                self.exposed.append(request.exposed)
            else:
                self.exposed_more += 1

    def to_dict(self) -> dict:
        return {
            "rule": self.rule, "severity": self.severity, "source": self.source,
            "first": self.first.isoformat(), "last": self.last.isoformat(), "requests": self.requests,
            "findings": dict(self.findings), "samples": self.samples, "tools": self.tools,
            "exposed": self.exposed, "exposed_more": self.exposed_more,
        }


@dataclass(frozen=True)
class _Request:
    """Requête suspecte, réduite à ce que l'incident doit retenir."""
    time: datetime
    path: str               # raccourci, pour l'affichage
    signs: tuple[str, ...]
    identity: int           # du chemin complet : deux longs chemins peuvent commencer pareil
    tool: str = ""
    exposed: str = ""       # fichier sensible donné par le serveur


@dataclass
class _Source:
    last: datetime
    recent: deque[_Request] = field(default_factory=deque)
    incident: WebIncident | None = None


class WebDetector:
    """`process` pour chaque événement ; `incidents` contient tout ce qui a été trouvé jusque-là."""

    def __init__(self, not_found: int = 20, sensitive: int = 3,
                 window: timedelta = timedelta(minutes=10)) -> None:
        self.limits = {NOT_FOUND: not_found, SENSITIVE: sensitive}   # chemins différents dans la fenêtre
        self.window = window
        self.incidents: list[WebIncident] = []
        self._sources = SourceTracker(window, _Source)

    def process(self, event: Event) -> None:
        if event.action != REQUEST:
            return
        request = inspect(event)
        if request is None:
            return
        key = source_key(event.ip)
        source = self._sources.get(key, event.time)
        source.last = max(source.last, event.time)
        if source.incident:
            source.incident.add(request)
            return
        # Une entrée par chemin : redemander cent fois la même image absente n'est pas un scan
        recent = source.recent = deque(
            old for old in source.recent
            if old.time >= event.time - self.window and old.identity != request.identity)
        recent.append(request)
        if request.tool or request.exposed or any(sign in INJECTIONS for sign in request.signs) or any(
                sum(sign in old.signs for old in recent) >= limit for sign, limit in self.limits.items()):
            source.incident = WebIncident(key, event.time, event.time, limits=self.limits)
            for old in recent:
                source.incident.add(old)
            source.incident.opened = source.incident.first
            recent.clear()
            self.incidents.append(source.incident)


def inspect(event: Event) -> _Request | None:
    """Signes suspects de la requête, ou None si elle est ordinaire."""
    raw_path = re.split(r"[?#]", event.path, maxsplit=1)[0]
    paths = clean_paths(raw_path)
    signs = []
    secret = next((path for path in paths if SECRETS.search(path)), "")
    if secret or (event.status == 404 and any(PANELS.search(path) for path in paths)):
        signs.append(SENSITIVE)
    if event.status == 404:
        signs.append(NOT_FOUND)
    tool = TOOLS.search(event.agent)
    if tool:
        signs.append(TOOL)
    signs += find_injections(event.path, event.referer, event.agent)
    if not signs:
        return None
    # L'exemple montre l'attaque là où elle se trouve, et rien d'autre
    shown = raw_path
    if find_injections(event.path):
        shown = excerpt(event.path)
    elif find_injections(event.referer):
        shown = f"{shorten(raw_path)} [referer : {excerpt(event.referer)}]"
    elif find_injections(event.agent):
        shown = f"{shorten(raw_path)} [navigateur : {event.agent}]"
    served = secret and event.status in (200, 206) and event.size > 0
    return _Request(event.time, shorten(shown), tuple(signs), identity=hash(raw_path),
                    tool=tool[1].lower() if tool else "",
                    exposed=shorten(secret) if served else "")


def shorten(text: str) -> str:
    """Garde le début et la fin : le nom du fichier est à la fin, le couper permettrait de le cacher."""
    return text if len(text) <= MAX_TEXT else text[:60] + "[...]" + text[-(MAX_TEXT - 65):]


def clean_paths(path: str) -> list[str]:
    """Formes simples d'un chemin : « //%2Eenv » et « /./.ENV » désignent souvent le fichier « /.env ».

    Les serveurs ne lisent pas tous un chemin de la même façon : nombre de décodages, « \\ » vu ou non
    comme « / », paramètres « ;x=1 » retirés ou non (Java), « // » fusionnés ou non, et tout cela dans un
    ordre variable. On donne toutes ces lectures : en choisir une seule laisserait passer les chemins
    construits pour les autres. Un chemin ordinaire n'en a qu'une.
    """
    forms = {path: 0}   # forme -> nombre de décodages
    waiting = deque(forms)
    while waiting and len(forms) < MAX_FORMS:
        form = waiting.popleft()
        steps = [(form.replace("\\", "/"), forms[form]), (re.sub(r";[^/]*", "", form), forms[form])]
        if forms[form] < MAX_DECODING:
            steps.append((unquote(form), forms[form] + 1))
        for new, decodings in steps:
            if new not in forms:
                forms[new] = decodings
                waiting.append(new)
    cleaned = [form.lower().rstrip(" \0") for form in forms]
    readings = [_resolve(form, merge=True) for form in cleaned]
    readings += [_resolve(form, merge=False) for form in cleaned if "//" in form]
    return list(dict.fromkeys(readings))


def _resolve(path: str, merge: bool) -> str:
    """Applique les « . » et « .. ». Si `merge` est faux, un segment vide (« // ») compte comme un dossier."""
    kept: list[str] = []
    for segment in path.split("/")[1:]:
        if segment == "..":
            if kept:
                kept.pop()
        elif segment != "." and (segment or not merge):
            kept.append(segment)
    return "/" + "/".join(segment for segment in kept if segment)
