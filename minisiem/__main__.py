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

from . import __version__
from .detect import (
    ACCOUNT_ENUMERATION,
    BRUTE_FORCE,
    CRITICAL,
    HIGH,
    MAX_ACCOUNTS,
    PASSWORD_SPRAYING,
    Incident,
    detect,
)
from .display import safe
from .events import INVALID_USER, LOGIN_FAILED, LOGIN_SUCCESS, REQUEST, Event
from .reader import LogError, ReadStats, read_events

LABELS = {LOGIN_FAILED: "connexions refusées", LOGIN_SUCCESS: "connexions réussies",
          INVALID_USER: "comptes inexistants", REQUEST: "requêtes web"}
RULES = {BRUTE_FORCE: "Brute-force SSH", PASSWORD_SPRAYING: "Password spraying SSH",
         ACCOUNT_ENUMERATION: "Recherche de comptes SSH"}
SEVERITIES = {HIGH: "ÉLEVÉE", CRITICAL: "CRITIQUE"}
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


def cmd_detect(args: argparse.Namespace) -> int:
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
    incidents = detect(heapq.merge(*streams, key=lambda event: event.time))
    incidents.sort(key=lambda incident: (incident.severity != CRITICAL, incident.first))

    summary = sys.stderr if args.json else sys.stdout
    for path, stats in zip(args.files, all_stats, strict=True):
        print_stats(path, stats, summary)
    for incident in incidents:
        if args.json:
            print(json.dumps(incident.to_dict()))
        else:
            print_incident(incident)
    print(f"\n{len(incidents)} alerte(s)", file=summary)
    return 2 if failed else 1 if incidents else 0


def print_incident(incident: Incident) -> None:
    print(f"\n[{SEVERITIES[incident.severity]}] {RULES[incident.rule]} depuis "
          f"{safe(incident.source) or 'une adresse inconnue (lignes piégées)'}")
    print(f"  du {incident.first:%Y-%m-%d %H:%M:%S} au {incident.last:%Y-%m-%d %H:%M:%S} (UTC)")
    top = ", ".join(f"{account_name(user)} ({count})" for user, count in incident.accounts.most_common(TOP))
    more = ", ..." if len(incident.accounts) > TOP else ""
    least = "au moins " if len(incident.accounts) >= MAX_ACCOUNTS else ""
    print(f"  {incident.failures} échec(s) sur {least}{len(incident.accounts)} compte(s) : {top}{more}")
    if incident.compromised:
        names = ", ".join(account_name(user) for user in incident.compromised)
        print(f"  connexion réussie pendant l'attaque : {names}. Compte peut-être compromis, à vérifier.")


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
