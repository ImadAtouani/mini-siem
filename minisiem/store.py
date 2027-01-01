"""Alertes enregistrées dans une base SQLite.

Analyser deux fois le même log ne crée pas de doublon : chaque incident a une clé stable (type, source,
date de début). Une alerte n'en remplace une autre que si elle contient au moins tout ce que l'autre
affirmait. Sinon, les deux sont gardées : mieux vaut une alerte en double qu'un fait effacé, par exemple
quand on relance l'analyse sur une partie des logs.
"""

from __future__ import annotations

import json
import os
import sqlite3
from collections.abc import Iterable
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .engine import ORDER, Alert
from .report import describe

APPLICATION_ID = 0x4D534945   # « MSIE » : reconnaît nos bases parmi les autres fichiers SQLite
VERSION = 1
SCHEMA = """
CREATE TABLE alerts (
    id INTEGER PRIMARY KEY,
    severity TEXT NOT NULL, rule TEXT NOT NULL, source TEXT NOT NULL,
    first TEXT NOT NULL, last TEXT NOT NULL,
    techniques TEXT NOT NULL,   -- liste JSON
    details TEXT NOT NULL,      -- texte affiché, déjà débarrassé des caractères de contrôle
    data TEXT NOT NULL,         -- alerte complète, en JSON
    content TEXT NOT NULL       -- faits et avancement, en JSON, pour comparer deux alertes
);
-- Incidents réunis dans chaque alerte
CREATE TABLE incidents (
    key TEXT NOT NULL,
    alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    PRIMARY KEY (key, alert_id)
);
CREATE INDEX incidents_by_alert ON incidents(alert_id);
"""
COLUMNS = ("severity", "rule", "source", "first", "last", "techniques", "details", "data", "content")


class StoreError(Exception):
    """Base illisible, occupée, ou qui n'est pas une base de minisiem."""


@dataclass(frozen=True)
class StoredAlert:
    id: int
    severity: str
    rule: str
    source: str
    first: str
    last: str
    techniques: list[str]
    details: str
    data: dict


class Store:
    def __init__(self, path: str | Path | None, create: bool = True) -> None:
        """`path` à None : base en mémoire, oubliée à la fermeture."""
        self.path = Path(path) if path is not None else ":memory:"
        try:
            if path is None:
                pass
            elif create:
                # Les alertes contiennent des noms de comptes : lisibles par leur seul propriétaire
                os.close(os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600))
            elif not Path(path).is_file():
                raise StoreError(f"{path} : base introuvable")
            self._db = sqlite3.connect(self.path, isolation_level=None)
        except (OSError, sqlite3.Error) as exc:
            raise StoreError(f"{path} : {exc}") from exc
        try:
            self._db.execute("PRAGMA foreign_keys = ON")
            self._prepare()
        except BaseException as exc:
            self._db.close()
            if isinstance(exc, sqlite3.Error):
                raise StoreError(f"{path} : {exc}") from exc
            raise

    def _prepare(self) -> None:
        with _transaction(self._db):   # deux programmes peuvent créer la base en même temps
            identity, = self._db.execute("PRAGMA application_id").fetchone()
            version, = self._db.execute("PRAGMA user_version").fetchone()
            tables, = self._db.execute("SELECT count(*) FROM sqlite_master").fetchone()
            if not tables:
                for statement in SCHEMA.split(";\n"):
                    self._db.execute(statement)
                self._db.execute(f"PRAGMA application_id = {APPLICATION_ID}")
                self._db.execute(f"PRAGMA user_version = {VERSION}")
            elif identity != APPLICATION_ID:
                raise StoreError(f"{self.path} : ce n'est pas une base de minisiem")
            elif version != VERSION:
                raise StoreError(f"{self.path} : version de base non prise en charge ({version})")

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> Store:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def save(self, alerts: Iterable[Alert]) -> tuple[int, int]:
        """Enregistre les alertes, toutes ou aucune. Renvoie (nouvelles, mises à jour)."""
        new = updated = 0
        try:
            with _transaction(self._db):
                for alert in alerts:
                    result = self._save_one(alert)
                    new += result == "new"
                    updated += result == "updated"
        except (sqlite3.Error, ValueError, KeyError) as exc:   # base abîmée
            raise StoreError(f"{self.path} : {exc}") from exc
        return new, updated

    def _save_one(self, alert: Alert) -> str:
        content = _Content(alert.facts, alert.progress)
        known = self._related(alert.keys)
        if any(stored.includes(content) for stored in known.values()):
            return "known"
        row = (alert.severity, alert.rule, alert.incident.source, alert.incident.first.isoformat(),
               alert.incident.last.isoformat(), json.dumps(alert.techniques), "\n".join(describe(alert)),
               json.dumps(alert.to_dict()), content.to_json())
        replaced = sorted(identifier for identifier, stored in known.items() if content.includes(stored))
        if not replaced:
            identifier = self._db.execute(f"INSERT INTO alerts ({','.join(COLUMNS)}) "
                                          f"VALUES ({','.join('?' * len(COLUMNS))})", row).lastrowid
        else:   # la plus ancienne garde son numéro ; les autres sont réunies avec elle
            identifier, *others = replaced
            self._db.execute(f"UPDATE alerts SET {','.join(f'{name} = ?' for name in COLUMNS)} WHERE id = ?",
                             (*row, identifier))
            self._db.executemany("DELETE FROM alerts WHERE id = ?", [(other,) for other in others])
        self._db.executemany("INSERT OR IGNORE INTO incidents VALUES (?, ?)",
                             [(key, identifier) for key in alert.keys])
        return "updated" if replaced else "new"

    def _related(self, keys: list[str]) -> dict[int, _Content]:
        """Alertes enregistrées qui ont un incident en commun."""
        # Une requête par clé : une longue campagne peut dépasser le nombre de paramètres permis
        return {identifier: _Content.from_json(content) for key in keys
                for identifier, content in self._db.execute(
                    "SELECT id, content FROM alerts JOIN incidents ON alert_id = id WHERE key = ?", (key,))}

    def alerts(self, since: datetime | None = None, severity: str | None = None) -> list[StoredAlert]:
        """Alertes encore actives depuis `since`, d'une gravité au moins égale, les plus récentes d'abord."""
        levels = ORDER[:ORDER.index(severity) + 1] if severity else ORDER
        query = ("SELECT id, severity, rule, source, first, last, techniques, details, data FROM alerts "
                 f"WHERE severity IN ({','.join('?' * len(levels))}) AND last >= ? "
                 "ORDER BY last DESC, id DESC")
        try:
            with closing(self._db.execute(query, (*levels, since.isoformat() if since else ""))) as rows:
                return [StoredAlert(*row[:6], json.loads(row[6]), row[7], json.loads(row[8])) for row in rows]
        except (sqlite3.Error, ValueError) as exc:
            raise StoreError(f"{self.path} : {exc}") from exc


@dataclass(frozen=True)
class _Content:
    facts: set[str]
    progress: dict[str, list]

    def includes(self, other: _Content) -> bool:
        """Vrai si l'autre n'apporte rien de plus."""
        return other.facts <= self.facts and all(
            key in self.progress and all(mine >= theirs for mine, theirs in
                                         zip(self.progress[key], values, strict=True))
            for key, values in other.progress.items())

    def to_json(self) -> str:
        return json.dumps({"facts": sorted(self.facts), "progress": self.progress})

    @classmethod
    def from_json(cls, text: str) -> _Content:
        data = json.loads(text)
        return cls(set(data["facts"]), data["progress"])


class _transaction:
    """BEGIN IMMEDIATE réserve l'écriture dès le début : ce qu'on lit ne change pas avant qu'on écrive."""

    def __init__(self, db: sqlite3.Connection) -> None:
        self.db = db

    def __enter__(self) -> None:
        self.db.execute("BEGIN IMMEDIATE")

    def __exit__(self, kind: object, *_exc: object) -> None:
        self.db.execute("ROLLBACK" if kind else "COMMIT")
