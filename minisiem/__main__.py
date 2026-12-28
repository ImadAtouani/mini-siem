"""Ligne de commande : python -m minisiem parse FICHIER [FICHIER...]"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone

from . import __version__
from .display import safe
from .events import INVALID_USER, LOGIN_FAILED, LOGIN_SUCCESS, REQUEST
from .reader import LogError, ReadStats, read_events

LABELS = {LOGIN_FAILED: "connexions refusées", LOGIN_SUCCESS: "connexions réussies",
          INVALID_USER: "comptes inexistants", REQUEST: "requêtes web"}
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
        print(f"{safe(path)} : {stats.lines} ligne(s), {stats.events} événement(s), "
              f"{stats.ignored} ignorée(s)", file=summary)
        if stats.too_long:
            print(f"  attention : {stats.too_long} ligne(s) trop longue(s), non analysée(s)", file=summary)
        if stats.unattributed:
            print(f"  attention : {stats.unattributed} événement(s) sans adresse sûre (détail avec --json)",
                  file=summary)
    if first and last:
        print(f"\nPériode : du {first:%Y-%m-%d %H:%M:%S} au {last:%Y-%m-%d %H:%M:%S} (UTC)", file=summary)
        for action, count in actions.most_common():
            print(f"  {count:>7}  {LABELS[action]}", file=summary)
        print("Adresses les plus actives :", file=summary)
        for ip, count in addresses.most_common(TOP):
            print(f"  {count:>7}  {safe(ip)}", file=summary)
    return code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="minisiem", description="Analyse de logs SSH et web.")
    parser.add_argument("--version", action="version", version=f"minisiem {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    parse = commands.add_parser("parse", help="lire des logs et résumer les événements trouvés")
    parse.add_argument("files", nargs="+", metavar="FICHIER")
    parse.add_argument("--json", action="store_true", help="écrire les événements en JSON, un par ligne")
    parse.add_argument("--year", type=year, metavar="AAAA",
                       help="année des dernières lignes, si le log n'en contient pas "
                            "(par défaut : déduite de la date du fichier)")
    parse.add_argument("--utc-offset", type=utc_offset, metavar="±HH:MM",
                       help="fuseau du serveur, si le log n'en contient pas, par exemple "
                            "--utc-offset=-05:00 (par défaut : celui de cette machine)")
    parse.set_defaults(run=cmd_parse)
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # consoles Windows qui ne gèrent pas l'Unicode
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    return args.run(args)


if __name__ == "__main__":
    sys.exit(main())
