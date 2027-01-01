"""Lecture d'un fichier de log, compressé ou non, ligne par ligne : un log de plusieurs Go ne remplit
pas la mémoire."""

from __future__ import annotations

import gzip
import zlib
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone, tzinfo
from pathlib import Path
from typing import BinaryIO

from .events import Event
from .ssh import parse_ssh
from .web import parse_web

GZIP_MAGIC = b"\x1f\x8b"
MAX_LINE = 256 * 1024  # octets ; une ligne plus longue est ignorée, et comptée comme telle


class LogError(Exception):
    """Fichier de log illisible."""


@dataclass
class ReadStats:
    lines: int = 0
    events: int = 0
    too_long: int = 0
    unattributed: int = 0  # événements gardés, mais sans adresse sûre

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
        with _open(Path(path)) as file:
            for line in _lines(file, stats):
                event = parse_line(line, stats, reference, tz)
                if event:
                    yield event
    except (EOFError, zlib.error, gzip.BadGzipFile) as exc:  # avant OSError, dont BadGzipFile hérite
        raise LogError(f"{path} : fichier compressé abîmé ou incomplet, lu jusqu'à la ligne "
                       f"{stats.lines}") from exc
    except OSError as exc:
        raise LogError(f"{path} : {exc.strerror or exc}") from exc


def parse_line(raw: bytes, stats: ReadStats, reference: datetime, tz: tzinfo | None) -> Event | None:
    """Événement d'une ligne. Une ligne ne peut correspondre qu'à un seul format : SSH commence par une
    date, le web par une adresse. Pas besoin de demander le type du fichier."""
    line = raw.rstrip(b"\r\n").decode("utf-8", "replace")
    event = parse_ssh(line, reference, tz) or parse_web(line)
    if event:
        stats.events += 1
        stats.unattributed += not event.ip
    return event


def _open(path: Path) -> BinaryIO:
    """Le contenu décide, pas l'extension : un log archivé peut porter n'importe quel nom."""
    with open(path, "rb") as file:
        compressed = file.read(2) == GZIP_MAGIC
    return gzip.open(path, "rb") if compressed else open(path, "rb")


def _reference(path: Path, year: int | None, tz: tzinfo | None) -> datetime:
    if year is None:
        return datetime.fromtimestamp(path.stat().st_mtime, timezone.utc)
    end = datetime(year, 12, 31, 23, 59, 59)
    end = end.replace(tzinfo=tz) if tz else end.astimezone()
    return end - timedelta(days=1)  # parse_ssh ajoute une journée de marge


def _lines(file: BinaryIO, stats: ReadStats) -> Iterator[bytes]:
    """Lignes séparées par « \\n » seulement : un autre caractère de fin de ligne glissé dans un nom
    d'utilisateur ne doit pas créer une fausse ligne."""
    while raw := file.readline(MAX_LINE):
        stats.lines += 1
        if len(raw) == MAX_LINE and not raw.endswith(b"\n"):
            stats.too_long += 1
            while (rest := file.readline(MAX_LINE)) and not rest.endswith(b"\n"):
                pass
            continue
        yield raw
