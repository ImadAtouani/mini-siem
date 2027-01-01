"""Alertes enregistrées dans une base SQLite.

Analyser deux fois le même log ne crée pas de doublon : chaque incident a une clé stable (type, source,
date de début). Une alerte déjà connue est mise à jour si elle s'est étendue ou aggravée, jamais
affaiblie : relancer l'analyse sur une partie des logs ne doit pas effacer ce qu'on savait.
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
    parts INTEGER NOT NULL,     -- incidents réunis dans l'alerte
    techniques TEXT NOT NULL,   -- liste JSON
    details TEXT NOT NULL,      -- texte affiché, déjà débarrassé des caractères de contrôle
    data TEXT NOT NULL          -- alerte complète, en JSON
);
-- Une alerte combinée réunit plusieurs incidents : chacun y mène
CREATE TABLE incidents (
    key TEXT PRIMARY KEY,
    alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE
);
CREATE INDEX incidents_by_alert ON incidents(alert_id);
"""
COLUMNS = ("severity", "rule", "source", "first", "last", "parts", "techniques", "details", "data")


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
    def __init__(self, path: str | Path, create: bool = True) -> None:
        self.path = Path(path)
        try:
            if create:
                # Les alertes contiennent des noms de comptes : lisibles par leur seul propriétaire
                os.close(os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600))
            elif not self.path.is_file():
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
        except sqlite3.Error as exc:
            raise StoreError(f"{self.path} : {exc}") from exc
        return new, updated

    def _save_one(self, alert: Alert) -> str:
        # Une requête par clé : une longue campagne peut dépasser le nombre de paramètres permis
        owners = {key: self._owner(key) for key in alert.keys}
        unseen = [key for key, owner in owners.items() if owner is None]
        known = [(owner, *self._db.execute("SELECT severity, parts, last FROM alerts WHERE id = ?",
                                           (owner,)).fetchone())
                 for owner in sorted({owner for owner in owners.values() if owner is not None})]
        row = (alert.severity, alert.rule, alert.incident.source, alert.incident.first.isoformat(),
               alert.incident.last.isoformat(), len(alert.keys), json.dumps(alert.techniques),
               "\n".join(describe(alert)), json.dumps(alert.to_dict()))
        new_rank = _rank(alert.severity, len(alert.keys), alert.incident.last.isoformat())
        richer = any(_rank(*stored) > new_rank for _, *stored in known)
        if richer and not unseen:
            return "known"    # la base en sait déjà plus
        if richer or not known:
            # Si la base en sait plus sur une partie, l'incident inédit est ajouté à part : rien ne se perd
            places = ",".join("?" * len(COLUMNS))
            identifier = self._db.execute(
                f"INSERT INTO alerts ({','.join(COLUMNS)}) VALUES ({places})", row).lastrowid
            self._link(unseen, identifier)
            return "new"
        identifier = known[0][0]
        before = self._db.execute("SELECT data FROM alerts WHERE id = ?", (identifier,)).fetchone()[0]
        self._link(alert.keys, identifier)
        for other, *_ in known[1:]:    # alertes séparées, maintenant réunies
            self._db.execute("UPDATE incidents SET alert_id = ? WHERE alert_id = ?", (identifier, other))
            self._db.execute("DELETE FROM alerts WHERE id = ?", (other,))
        self._db.execute(f"UPDATE alerts SET {','.join(f'{name} = ?' for name in COLUMNS)} WHERE id = ?",
                         (*row, identifier))
        return "known" if before == row[-1] and len(known) == 1 else "updated"

    def _owner(self, key: str) -> int | None:
        found = self._db.execute("SELECT alert_id FROM incidents WHERE key = ?", (key,)).fetchone()
        return found[0] if found else None

    def _link(self, keys: Iterable[str], identifier: int) -> None:
        self._db.executemany("INSERT INTO incidents VALUES (?, ?) "
                             "ON CONFLICT(key) DO UPDATE SET alert_id = excluded.alert_id",
                             [(key, identifier) for key in keys])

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


def _rank(severity: str, parts: int, last: str) -> tuple[int, int, str]:
    return (-ORDER.index(severity), parts, last)


class _transaction:
    """BEGIN IMMEDIATE réserve l'écriture dès le début : ce qu'on lit ne change pas avant qu'on écrive."""

    def __init__(self, db: sqlite3.Connection) -> None:
        self.db = db

    def __enter__(self) -> None:
        self.db.execute("BEGIN IMMEDIATE")

    def __exit__(self, kind: object, *_exc: object) -> None:
        self.db.execute("ROLLBACK" if kind else "COMMIT")
