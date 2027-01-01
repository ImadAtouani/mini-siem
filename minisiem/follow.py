"""Suivi de logs en temps réel, comme « tail -F ».

La rotation des logs est le point délicat. Le fichier peut être :
- renommé et remplacé par un nouveau ; le serveur écrit encore un moment dans l'ancien, qu'on continue
  donc à lire ;
- copié puis vidé sur place : on repart du début.
"""

from __future__ import annotations

import heapq
import io
import os
import stat
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta, timezone, tzinfo
from pathlib import Path

from .engine import Alert, Engine
from .events import Event
from .reader import GZIP_MAGIC, MAX_LINE, LogError, ReadStats, parse_line
from .store import Store, StoreError

# Sous Windows, garder le fichier ouvert empêcherait le serveur de le renommer : on le rouvre à chaque
# fois. Ce qui est écrit entre la dernière lecture et la rotation y est donc perdu.
KEEP_OPEN = os.name != "nt"
HEAD = 256             # octets du début, pour reconnaître un fichier vidé puis rempli de nouveau
RETIRED_ROUNDS = 30    # tours sans rien de neuf avant d'abandonner un fichier renommé


class _Tail:
    """Un fichier ouvert et la position de lecture."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.file = _open(path)
        info = os.fstat(self.file.fileno())
        self.identity = (info.st_dev, info.st_ino)
        self.position = 0
        self.head = b""
        self._partial = b""      # ligne pas encore terminée
        self._skipping = False   # dans une ligne trop longue

    def go_to_end(self) -> None:
        self.position = self.file.seek(0, os.SEEK_END)
        if self.position:
            self.file.seek(self.position - 1)
            self._skipping = self.file.read(1) != b"\n"   # milieu d'une ligne : elle est ignorée
        self._remember_head()

    def reopen(self) -> bool:
        """Rouvre le même fichier. Faux si le nom désigne maintenant un autre fichier."""
        file = _open(self.path)
        info = os.fstat(file.fileno())
        if (info.st_dev, info.st_ino) != self.identity:
            file.close()
            return False
        self.file.close()
        self.file = file
        return True

    def restart_if_emptied(self) -> None:
        size = os.fstat(self.file.fileno()).st_size
        self.file.seek(0)
        if size < self.position or self.file.read(len(self.head)) != self.head:
            self.position, self.head, self._partial, self._skipping = 0, b"", b"", False

    def lines(self, stats: ReadStats) -> Iterator[bytes]:
        """Lignes terminées depuis la dernière lecture."""
        self.file.seek(self.position)
        buffered = io.BufferedReader(self.file, 64 * 1024)   # le temps de cette lecture seulement
        try:
            yield from self._split(buffered, stats)
        finally:
            buffered.detach()
        self._remember_head()

    def _split(self, buffered: io.BufferedReader, stats: ReadStats) -> Iterator[bytes]:
        while piece := buffered.readline(MAX_LINE - len(self._partial)):
            self.position += len(piece)
            complete = piece.endswith(b"\n")
            if self._skipping:
                self._skipping = not complete
                continue
            line = self._partial + piece
            self._partial = b""
            if complete:
                stats.lines += 1
                yield line
            elif len(line) >= MAX_LINE:
                stats.lines += 1
                stats.too_long += 1
                self._skipping = True
            else:
                self._partial = line   # fin du fichier : la suite arrivera plus tard

    def last_line(self, stats: ReadStats) -> Iterator[bytes]:
        """Dernière ligne d'un fichier abandonné, même sans fin de ligne."""
        if self._partial:
            stats.lines += 1
            yield self._partial
            self._partial = b""

    def _remember_head(self) -> None:
        if len(self.head) < min(HEAD, self.position):
            self.file.seek(0)
            self.head = self.file.read(min(HEAD, self.position))


def _open(path: Path) -> io.FileIO:
    """Ouvre sans mémoire tampon : elle garderait l'ancien contenu d'un fichier vidé entre deux lectures."""
    # O_NONBLOCK : ouvrir un tube nommé bloquerait le programme
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0))
    if not stat.S_ISREG(os.fstat(descriptor).st_mode):
        os.close(descriptor)
        raise LogError(f"{path} : ce n'est pas un fichier ordinaire")
    return io.FileIO(descriptor, "rb")


class LogFollower:
    def __init__(self, path: str | Path, tz: tzinfo | None = None, new_only: bool = False) -> None:
        self.path = Path(path)
        self.tz = tz
        self.stats = ReadStats()
        try:
            self._tail = _Tail(self.path)
            if self._tail.file.read(2) == GZIP_MAGIC:
                self._tail.file.close()
                raise LogError(f"{path} : un fichier compressé ne se suit pas (utilisez detect)")
            if new_only:
                self._tail.go_to_end()
        except OSError as exc:
            raise LogError(f"{path} : {exc.strerror or exc}") from exc
        self._retired: _Tail | None = None
        self._idle = 0

    def poll(self) -> Iterator[Event]:
        """Événements écrits depuis le dernier appel."""
        try:
            yield from self._read_retired()
            yield from self._read(self._tail)
            if self._is_replaced():
                yield from self._switch()
        except FileNotFoundError:
            pass   # rotation en cours : le nouveau fichier n'existe pas encore
        except OSError as exc:
            raise LogError(f"{self.path} : {exc.strerror or exc}") from exc
        finally:
            if not KEEP_OPEN:
                self._tail.file.close()

    def close(self) -> None:
        self._tail.file.close()
        if self._retired:
            self._retired.file.close()

    def _read(self, tail: _Tail) -> Iterator[Event]:
        if tail.file.closed and not tail.reopen():
            return   # Windows : remplacé entre deux lectures, traité par _is_replaced
        tail.restart_if_emptied()
        yield from self._parse(tail, tail.lines(self.stats))

    def _read_retired(self) -> Iterator[Event]:
        if not self._retired:
            return
        before = self._retired.position
        yield from self._parse(self._retired, self._retired.lines(self.stats))
        self._idle = 0 if self._retired.position > before else self._idle + 1
        if self._idle >= RETIRED_ROUNDS:
            yield from self._drop_retired()

    def _drop_retired(self) -> Iterator[Event]:
        if self._retired:
            yield from self._parse(self._retired, self._retired.last_line(self.stats))
            self._retired.file.close()
            self._retired = None

    def _is_replaced(self) -> bool:
        info = os.stat(self.path)
        return (info.st_dev, info.st_ino) != self._tail.identity

    def _switch(self) -> Iterator[Event]:
        new = _Tail(self.path)
        yield from self._drop_retired()   # une deuxième rotation : le plus ancien est fini
        if self._tail.file.closed:
            yield from self._parse(None, self._tail.last_line(self.stats))
        else:
            self._retired, self._idle = self._tail, 0
        self._tail = new
        yield from self._read(new)

    def _parse(self, tail: _Tail | None, lines: Iterator[bytes]) -> Iterator[Event]:
        written = os.fstat(tail.file.fileno()).st_mtime if tail else datetime.now(timezone.utc).timestamp()
        reference = datetime.fromtimestamp(written, timezone.utc)
        for line in lines:
            event = parse_line(line, self.stats, reference, self.tz)
            if event:
                yield event


class Monitor:
    """Relie les logs suivis, la détection, l'affichage et la base."""

    def __init__(self, followers: list[LogFollower], engine: Engine, on_alert: Callable[[Alert], None],
                 on_error: Callable[[str], None], store: Store | None = None) -> None:
        self.followers = followers
        self.engine = engine
        self.on_alert = on_alert
        self.on_error = on_error
        self.store = store
        self._shown: dict[str, set[str]] = {}          # incident -> faits déjà affichés
        self._errors: set[str] = set()                 # erreurs en cours, signalées une seule fois
        self._unsaved = False
        self._latest: datetime | None = None
        self._cleaned: datetime | None = None

    @property
    def errors(self) -> list[str]:
        """Erreurs du dernier tour, qui durent peut-être depuis plusieurs."""
        return sorted(self._errors)

    def step(self) -> bool:
        """Lit ce qui est nouveau, puis affiche et enregistre les alertes nouvelles ou aggravées.
        Renvoie True si les alertes ont pu changer."""
        errors: set[str] = set()
        received = False
        for event in heapq.merge(*(self._events(follower, errors) for follower in self.followers),
                                 key=lambda event: event.time):
            self.engine.process(event)
            self._latest = max(self._latest or event.time, event.time)
            received = True
        changed = received or self._unsaved
        if changed:
            self._update(errors)
        for message in sorted(errors - self._errors):
            self.on_error(message)
        self._errors = errors
        return changed

    def _events(self, follower: LogFollower, errors: set[str]) -> Iterator[Event]:
        try:
            yield from follower.poll()
        except LogError as exc:   # un log illisible n'arrête pas la surveillance des autres
            errors.add(str(exc))

    def _update(self, errors: set[str]) -> None:
        alerts = self.engine.alerts
        for alert in alerts:
            # Affichée si elle apporte un fait nouveau : gravité, compte compromis, fichier exposé...
            shown = set().union(*(self._shown.get(key, ()) for key in alert.keys))
            if not alert.facts <= shown:
                self.on_alert(alert)
                shown |= alert.facts
            self._shown.update(dict.fromkeys(alert.keys, shown))
        if self.store:
            try:
                self.store.save(alerts)
                self._unsaved = False
            except StoreError as exc:   # base occupée, disque plein... : nouvel essai au prochain tour
                errors.add(str(exc))
                self._unsaved = True
        self._clean()

    def _clean(self) -> None:
        """Oublie les attaques terminées depuis longtemps : le programme peut tourner des mois."""
        if self._latest is None or self._unsaved:
            return
        now = min(self._latest, datetime.now(timezone.utc))
        if self._cleaned and now < self._cleaned + timedelta(hours=1):
            return
        self._cleaned = now
        self.engine.forget_before(now)
        kept = {key for alert in self.engine.alerts for key in alert.keys}
        self._shown = {key: facts for key, facts in self._shown.items() if key in kept}
