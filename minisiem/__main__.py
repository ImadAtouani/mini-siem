"""Ligne de commande : python -m minisiem parse|detect|watch FICHIER [FICHIER...]"""

from __future__ import annotations

import argparse
import heapq
import json
import re
import sys
import time
from collections import Counter
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import __version__
from .display import safe
from .engine import ORDER, Alert, Engine
from .events import INVALID_USER, LOGIN_FAILED, LOGIN_SUCCESS, REQUEST, Event
from .export import FORMATS, export
from .follow import LogFollower, Monitor
from .reader import LogError, ReadStats, read_events
from .report import describe, title
from .rules import Rules, RulesError
from .rules import load as load_rules
from .store import Store, StoreError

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
    if args.db:
        try:
            with Store(args.db) as store:
                new, updated = store.save(alerts)
        except StoreError as exc:
            print(f"Erreur : {safe(str(exc))}", file=sys.stderr)
            return 2
        print(f"{safe(args.db)} : {new} nouvelle(s), {updated} mise(s) à jour", file=summary)
    return 2 if failed else 1 if alerts else 0


def print_alert(alert: Alert) -> None:
    print()
    print(title(alert.severity, alert.rule, alert.incident.source))
    for line in describe(alert):
        print(f"  {line}")


def cmd_watch(args: argparse.Namespace) -> int:
    def on_alert(alert: Alert) -> None:
        if args.json:
            print(json.dumps(alert.to_dict()))
        else:
            print_alert(alert)
        sys.stdout.flush()   # visible tout de suite, même à travers un tube

    def on_error(message: str) -> None:
        print(f"Erreur : {safe(message)}", file=sys.stderr, flush=True)

    store = None
    followers: list[LogFollower] = []
    try:
        engine = Engine(load_rules(args.rules) if args.rules else None)
        for path in args.files:
            followers.append(LogFollower(path, tz=args.utc_offset, new_only=args.new_only))
        store = Store(args.db) if args.db else None
        monitor = Monitor(followers, engine, on_alert, on_error, store)
        print(f"Surveillance de {len(followers)} log(s), Ctrl+C pour arrêter", file=sys.stderr, flush=True)
        rounds = 0
        while True:
            monitor.step()
            rounds += 1
            if rounds == args.count:
                return 0
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nSurveillance arrêtée.", file=sys.stderr)
        return 0
    except (RulesError, LogError, StoreError) as exc:
        on_error(str(exc))
        return 2
    finally:
        for follower in followers:
            follower.close()
        if store:
            store.close()


def seconds(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        value = 0
    if not 0.1 <= value <= 3600:   # refuse aussi « nan »
        raise argparse.ArgumentTypeError("nombre de secondes attendu, de 0.1 à 3600")
    return value


def cmd_alerts(args: argparse.Namespace) -> int:
    try:
        with Store(args.db, create=False) as store:
            alerts = store.alerts(args.since, args.severity)
        if args.export:
            export(alerts, args.export)
    except (StoreError, OSError) as exc:
        print(f"Erreur : {safe(str(exc))}", file=sys.stderr)
        return 2
    if args.export:
        print(f"{len(alerts)} alerte(s) exportée(s) vers {safe(args.export)}")
        return 0
    for alert in alerts:
        print(f"{title(alert.severity, alert.rule, alert.source)}  (n° {alert.id})")
        for line in alert.details.split("\n"):
            print(f"  {safe(line)}")
        print()
    print(f"{len(alerts)} alerte(s)")
    return 0


def day(text: str) -> datetime:
    try:
        return datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except ValueError:
        raise argparse.ArgumentTypeError("date attendue : AAAA-MM-JJ") from None


def export_path(text: str) -> str:
    if Path(text).suffix.lower() not in FORMATS:
        raise argparse.ArgumentTypeError("le nom du fichier doit finir par .json ou .csv")
    return text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="minisiem", description="Analyse de logs SSH et web.")
    parser.add_argument("--version", action="version", version=f"minisiem {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    parse = commands.add_parser("parse", help="lire des logs et résumer les événements trouvés")
    detect_command = commands.add_parser(
        "detect", help="chercher des attaques",
        epilog="Code de sortie : 0 = aucune alerte, 1 = au moins une alerte, 2 = fichier illisible.")
    watch = commands.add_parser("watch", help="surveiller des logs en temps réel")
    for command in (parse, detect_command, watch):
        command.add_argument("files", nargs="+", metavar="FICHIER")
        command.add_argument("--json", action="store_true",
                             help="écrire le résultat en JSON, un élément par ligne")
        command.add_argument("--utc-offset", type=utc_offset, metavar="±HH:MM",
                             help="fuseau du serveur, si le log n'en contient pas, par exemple "
                                  "--utc-offset=-05:00 (par défaut : celui de cette machine)")
    for command in (parse, detect_command):
        command.add_argument("--year", type=year, metavar="AAAA",
                             help="année des dernières lignes, si le log n'en contient pas "
                                  "(par défaut : déduite de la date du fichier)")
    for command in (detect_command, watch):
        command.add_argument("--rules", metavar="FICHIER",
                             help="réglages de la détection, en JSON (modèle : minisiem rules)")
        command.add_argument("--db", metavar="BASE",
                             help="enregistrer les alertes dans cette base SQLite, sans doublon")
    watch.add_argument("-i", "--interval", type=seconds, default=2, metavar="SECONDES",
                       help="temps entre deux lectures (défaut : 2)")
    watch.add_argument("--new-only", action="store_true",
                       help="ignorer ce que les logs contiennent déjà au démarrage")
    watch.add_argument("--count", type=int, metavar="N", help="s'arrêter après N lectures")
    watch.set_defaults(run=cmd_watch)
    alerts = commands.add_parser("alerts", help="relire ou exporter les alertes enregistrées")
    alerts.add_argument("db", metavar="BASE", help="base créée par detect --db")
    alerts.add_argument("--since", type=day, metavar="AAAA-MM-JJ",
                        help="seulement les attaques encore actives à partir de ce jour (UTC)")
    alerts.add_argument("--severity", choices=ORDER, help="gravité minimale")
    alerts.add_argument("--export", type=export_path, metavar="FICHIER",
                        help="écrire les alertes dans un fichier .json ou .csv")
    alerts.set_defaults(run=cmd_alerts)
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
