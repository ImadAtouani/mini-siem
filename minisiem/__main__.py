"""Ligne de commande : python -m minisiem parse|detect FICHIER [FICHIER...]"""

from __future__ import annotations

import argparse
import heapq
import json
import re
import sys
from collections import Counter
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone

from . import __version__, mitre
from .correlation import MULTI_VECTOR, Campaign
from .detect import ACCOUNT_ENUMERATION, BRUTE_FORCE, MAX_ACCOUNTS, PASSWORD_SPRAYING, Incident
from .detect_web import NOT_FOUND, SENSITIVE, TOOL, WEB_INJECTION, WEB_SCAN, WebIncident
from .display import safe
from .engine import Alert, Engine
from .events import INVALID_USER, LOGIN_FAILED, LOGIN_SUCCESS, REQUEST, Event
from .injection import SQLI, TRAVERSAL, XSS
from .reader import LogError, ReadStats, read_events
from .rules import Rules, RulesError
from .rules import load as load_rules
from .tracker import CRITICAL, HIGH, MEDIUM

LABELS = {LOGIN_FAILED: "connexions refusées", LOGIN_SUCCESS: "connexions réussies",
          INVALID_USER: "comptes inexistants", REQUEST: "requêtes web"}
RULES = {BRUTE_FORCE: "Brute-force SSH", PASSWORD_SPRAYING: "Password spraying SSH",
         ACCOUNT_ENUMERATION: "Recherche de comptes SSH", WEB_SCAN: "Scan web",
         WEB_INJECTION: "Attaque web", MULTI_VECTOR: "Attaque combinée SSH et web"}
SIGNS = {NOT_FOUND: "pages absentes", SENSITIVE: "chemins sensibles", TOOL: "outil d'attaque",
         SQLI: "injection SQL", XSS: "XSS", TRAVERSAL: "remontée de dossiers"}
SEVERITIES = {MEDIUM: "MOYENNE", HIGH: "ÉLEVÉE", CRITICAL: "CRITIQUE"}
TOP = 5


def utc_offset(text: str) -> timezone:
    match = re.fullmatch(r"([+-])(\d{2}):(\d{2})", text, re.ASCII)
    if not match or int(match[2]) > 14 or int(match[3]) > 59:
        raise argparse.ArgumentTypeError("format attendu : +01:00 ou -05:00")
    delta = timedelta(hours=int(match[2]), minutes=int(match[3]))
    return timezone(-delta if match[1] == "-" else delta)


def year(text: str) -> int:
    if not re.fullmatch(r"\d{4}", text, re.ASCII) or not 1970 <= int(text) <= 9000:
        raise argparse.ArgumentTypeError("année sur 4 chiffres attendue")
    return int(text)


def print_stats(path: str, stats: ReadStats, output) -> None:
    print(f"{safe(path)} : {stats.lines} ligne(s), {stats.events} événement(s), "
          f"{stats.ignored} ignorée(s)", file=output)
    if stats.too_long:
        print(f"  attention : {stats.too_long} ligne(s) trop longue(s), non analysée(s)", file=output)
    if stats.unattributed:
        print(f"  attention : {stats.unattributed} événement(s) sans adresse sûre (détail avec parse --json)",
              file=output)


def cmd_parse(args: argparse.Namespace) -> int:
    code = 0
    actions: Counter[str] = Counter()
    addresses: Counter[str] = Counter()
    first: datetime | None = None
    last: datetime | None = None
    summary = sys.stderr if args.json else sys.stdout  # avec --json, la sortie ne contient que du JSON
    for path in args.files:
        stats = ReadStats()
        try:
            for event in read_events(path, stats, year=args.year, tz=args.utc_offset):
                actions[event.action] += event.count
                if event.ip:
                    addresses[event.ip] += event.count
                first = min(first or event.time, event.time)
                last = max(last or event.time, event.time)
                if args.json:
                    print(json.dumps(event.to_dict()))
        except LogError as exc:
            print(f"Erreur : {safe(str(exc))}", file=sys.stderr)
            code = 2
        print_stats(path, stats, summary)
    if first and last:
        print(f"\nPériode : du {first:%Y-%m-%d %H:%M:%S} au {last:%Y-%m-%d %H:%M:%S} (UTC)", file=summary)
        for action, count in actions.most_common():
            print(f"  {count:>7}  {LABELS[action]}", file=summary)
        print("Adresses les plus actives :", file=summary)
        for ip, count in addresses.most_common(TOP):
            print(f"  {count:>7}  {safe(ip)}", file=summary)
    return code


def cmd_rules(_args: argparse.Namespace) -> int:
    print(json.dumps(Rules().to_dict(), indent=2))
    return 0


def cmd_detect(args: argparse.Namespace) -> int:
    try:  # avant de lire les logs : une erreur de réglage se voit tout de suite
        engine = Engine(load_rules(args.rules) if args.rules else None)
    except RulesError as exc:
        print(f"Erreur : {safe(str(exc))}", file=sys.stderr)
        return 2
    failed: list[str] = []
    all_stats = [ReadStats() for _ in args.files]

    def events(path: str, stats: ReadStats) -> Iterator[Event]:
        try:
            yield from read_events(path, stats, year=args.year, tz=args.utc_offset)
        except LogError as exc:  # les autres fichiers, et ce qui a été lu de celui-ci, comptent quand même
            print(f"Erreur : {safe(str(exc))}", file=sys.stderr)
            failed.append(path)

    # Chaque fichier est déjà dans l'ordre : on les fusionne par date, sans les charger en mémoire
    streams = [events(path, stats) for path, stats in zip(args.files, all_stats, strict=True)]
    for event in heapq.merge(*streams, key=lambda event: event.time):
        engine.process(event)
    alerts = engine.alerts

    summary = sys.stderr if args.json else sys.stdout
    for path, stats in zip(args.files, all_stats, strict=True):
        print_stats(path, stats, summary)
    if engine.trusted_events:
        print(f"{engine.trusted_events} événement(s) ignoré(s), venus de sources de confiance", file=summary)
    for alert in alerts:
        if args.json:
            print(json.dumps(alert.to_dict()))
        else:
            print_alert(alert)
    hidden = f", {engine.hidden} masquée(s) par les règles" if engine.hidden else ""
    print(f"\n{len(alerts)} alerte(s){hidden}", file=summary)
    return 2 if failed else 1 if alerts else 0


def print_alert(alert: Alert) -> None:
    incident = alert.incident
    print(f"\n[{SEVERITIES[alert.severity]}] {RULES[incident.rule]} depuis "
          f"{safe(incident.source) or 'une adresse inconnue (lignes piégées)'}")
    print(f"  du {incident.first:%Y-%m-%d %H:%M:%S} au {incident.last:%Y-%m-%d %H:%M:%S} (UTC)")
    if isinstance(incident, Campaign):
        for part in incident.incidents:
            print(f"  - {RULES[part.rule]}, à partir de {part.first:%H:%M:%S}")
            print_details(part, "    ")
        if incident.logins:
            print("  connexion SSH réussie après le début de l'attaque web : "
                  f"{account_names(incident.logins)}. Compte peut-être compromis, à vérifier.")
    else:
        print_details(incident, "  ")
    names = ", ".join(f"{technique} {mitre.NAMES[technique]}" for technique in alert.techniques)
    print(f"  MITRE ATT&CK : {names}")


def print_details(incident: Incident | WebIncident, indent: str) -> None:
    lines = web_details(incident) if isinstance(incident, WebIncident) else login_details(incident)
    for line in lines:
        print(indent + line)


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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="minisiem", description="Analyse de logs SSH et web.")
    parser.add_argument("--version", action="version", version=f"minisiem {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    parse = commands.add_parser("parse", help="lire des logs et résumer les événements trouvés")
    detect_command = commands.add_parser(
        "detect", help="chercher des attaques",
        epilog="Code de sortie : 0 = aucune alerte, 1 = au moins une alerte, 2 = fichier illisible.")
    for command in (parse, detect_command):
        command.add_argument("files", nargs="+", metavar="FICHIER")
        command.add_argument("--json", action="store_true",
                             help="écrire le résultat en JSON, un élément par ligne")
        command.add_argument("--year", type=year, metavar="AAAA",
                             help="année des dernières lignes, si le log n'en contient pas "
                                  "(par défaut : déduite de la date du fichier)")
        command.add_argument("--utc-offset", type=utc_offset, metavar="±HH:MM",
                             help="fuseau du serveur, si le log n'en contient pas, par exemple "
                                  "--utc-offset=-05:00 (par défaut : celui de cette machine)")
    detect_command.add_argument("--rules", metavar="FICHIER",
                                help="réglages de la détection, en JSON (modèle : minisiem rules)")
    rules = commands.add_parser("rules", help="afficher les réglages par défaut, à copier dans un fichier")
    rules.set_defaults(run=cmd_rules)
    parse.set_defaults(run=cmd_parse)
    detect_command.set_defaults(run=cmd_detect)
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # consoles Windows qui ne gèrent pas l'Unicode
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    return args.run(args)


if __name__ == "__main__":
    sys.exit(main())
