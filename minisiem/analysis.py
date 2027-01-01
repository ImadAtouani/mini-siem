"""Analyse complète de fichiers de logs : la même pour la ligne de commande et l'application."""

from __future__ import annotations

import heapq
import threading
from collections.abc import Callable, Iterator, Sequence
from datetime import tzinfo
from pathlib import Path

from .engine import Engine
from .events import Event
from .reader import LogError, ReadStats, read_events

PROGRESS_EVERY = 20_000   # événements


def analyze(files: Sequence[str | Path], engine: Engine, on_error: Callable[[str], None],
            year: int | None = None, tz: tzinfo | None = None, stop: threading.Event | None = None,
            on_progress: Callable[[int], None] | None = None) -> list[ReadStats]:
    """Envoie les événements de tous les fichiers à `engine`, dans l'ordre des dates.

    Un fichier illisible est signalé par `on_error` ; les autres, et ce qui a été lu de celui-ci,
    comptent quand même. `stop` permet d'arrêter avant la fin.
    """
    all_stats = [ReadStats() for _ in files]

    def events(path: str | Path, stats: ReadStats) -> Iterator[Event]:
        try:
            yield from read_events(path, stats, year=year, tz=tz)
        except LogError as exc:
            on_error(str(exc))

    # Chaque fichier est déjà dans l'ordre : on les fusionne par date, sans les charger en mémoire
    streams = [events(path, stats) for path, stats in zip(files, all_stats, strict=True)]
    for count, event in enumerate(heapq.merge(*streams, key=lambda event: event.time), start=1):
        engine.process(event)
        if count % PROGRESS_EVERY == 0:
            if stop and stop.is_set():
                break
            if on_progress:
                on_progress(count)
    return all_stats
