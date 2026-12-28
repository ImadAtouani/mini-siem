"""Lecture d'un fichier de log, ligne par ligne : un log de plusieurs Go ne remplit pas la mémoire."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone, tzinfo
from pathlib import Path
from typing import BinaryIO

from .events import Event
from .ssh import parse_ssh

MAX_LINE = 256 * 1024  # octets ; une ligne plus longue est ignorée, et comptée comme telle


class LogError(Exception):
    """Fichier de log illisible."""


@dataclass
class ReadStats:
    lines: int = 0
    events: int = 0
    too_long: int = 0

    @property
    def ignored(self) -> int:
        """Lignes sans événement connu (cron, sudo, fin de connexion...)."""
        return self.lines - self.events


def read_events(path: str | Path, stats: ReadStats | None = None, year: int | None = None,
                tz: tzinfo | None = None) -> Iterator[Event]:
    """Événements du fichier, dans l'ordre des lignes. `stats` est mis à jour au fil de la lecture.

    `year` : année des dernières lignes d'un log syslog, si la date du fichier n'est pas fiable.
    `tz` : fuseau du serveur, pour les dates qui n'en ont pas (par défaut, celui de cette machine).
    """
    stats = stats if stats is not None else ReadStats()
    try:
        reference = _reference(Path(path), year, tz)
        with open(path, "rb") as file:
            for line in _lines(file, stats):
                event = parse_ssh(line, reference, tz)
                if event:
                    stats.events += 1
                    yield event
    except OSError as exc:
        raise LogError(f"{path} : {exc.strerror or exc}") from exc


def _reference(path: Path, year: int | None, tz: tzinfo | None) -> datetime:
    if year is None:
        return datetime.fromtimestamp(path.stat().st_mtime, timezone.utc)
    end = datetime(year, 12, 31, 23, 59, 59)
    end = end.replace(tzinfo=tz) if tz else end.astimezone()
    return end - timedelta(days=1)  # parse_ssh ajoute une journée de marge


def _lines(file: BinaryIO, stats: ReadStats) -> Iterator[str]:
    """Lignes séparées par « \\n » seulement : un autre caractère de fin de ligne glissé dans un nom
    d'utilisateur ne doit pas créer une fausse ligne."""
    while raw := file.readline(MAX_LINE):
        stats.lines += 1
        if len(raw) == MAX_LINE and not raw.endswith(b"\n"):
            stats.too_long += 1
            while (rest := file.readline(MAX_LINE)) and not rest.endswith(b"\n"):
                pass
            continue
        yield raw.rstrip(b"\r\n").decode("utf-8", "replace")
