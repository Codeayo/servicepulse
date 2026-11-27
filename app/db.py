"""SQLite storage layer.

A single connection guarded by a lock is shared by the async scheduler and the
FastAPI thread pool. Every statement is short, so contention is negligible at
the scale this service targets (hundreds of endpoints). WAL mode lets readers
proceed while a write is in progress.
"""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS endpoints (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    name                  TEXT    NOT NULL,
    url                   TEXT    NOT NULL,
    method                TEXT    NOT NULL DEFAULT 'GET',
    expected_status       INTEGER NOT NULL DEFAULT 200,
    max_latency_ms        INTEGER NOT NULL DEFAULT 1000,
    timeout_ms            INTEGER NOT NULL DEFAULT 5000,
    interval_sec          INTEGER NOT NULL DEFAULT 60,
    failure_threshold     INTEGER NOT NULL DEFAULT 2,
    recovery_threshold    INTEGER NOT NULL DEFAULT 2,
    assertions_json       TEXT    NOT NULL DEFAULT '[]',
    headers_json          TEXT    NOT NULL DEFAULT '{}',
    is_active             INTEGER NOT NULL DEFAULT 1,
    created_at            TEXT    NOT NULL,
    last_checked_at       TEXT,
    consecutive_failures  INTEGER NOT NULL DEFAULT 0,
    consecutive_successes INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS probe_runs (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    endpoint_id            INTEGER NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    checked_at             TEXT    NOT NULL,
    ok                     INTEGER NOT NULL,
    status_code            INTEGER,
    latency_ms             REAL,
    error_type             TEXT,
    error_detail           TEXT,
    ssl_days_remaining     INTEGER,
    failed_checks_json     TEXT    NOT NULL DEFAULT '[]',
    schedule_drift_ms      REAL
);
CREATE INDEX IF NOT EXISTS idx_runs_endpoint_time ON probe_runs(endpoint_id, checked_at DESC);

CREATE TABLE IF NOT EXISTS incidents (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    endpoint_id      INTEGER NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    status           TEXT    NOT NULL CHECK (status IN ('open', 'acknowledged', 'resolved')),
    severity         TEXT    NOT NULL CHECK (severity IN ('critical', 'major', 'minor')),
    cause            TEXT    NOT NULL,
    error_type       TEXT,
    first_failure_at TEXT    NOT NULL,
    opened_at        TEXT    NOT NULL,
    acknowledged_at  TEXT,
    resolved_at      TEXT,
    resolution       TEXT CHECK (resolution IN ('auto', 'manual')),
    root_cause_note  TEXT
);
CREATE INDEX IF NOT EXISTS idx_incidents_endpoint_status ON incidents(endpoint_id, status);

CREATE TABLE IF NOT EXISTS incident_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    at          TEXT    NOT NULL,
    kind        TEXT    NOT NULL,
    message     TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incident_events_incident ON incident_events(incident_id, at);

CREATE TABLE IF NOT EXISTS alert_deliveries (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id      INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    event            TEXT    NOT NULL,
    target           TEXT,
    status           TEXT    NOT NULL CHECK (status IN ('delivered', 'failed', 'skipped')),
    attempts         INTEGER NOT NULL DEFAULT 0,
    last_status_code INTEGER,
    last_error       TEXT,
    created_at       TEXT    NOT NULL,
    finished_at      TEXT
);
"""


class Database:
    def __init__(self, path: str) -> None:
        self.path = path
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON")
            if path != ":memory:":
                self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def execute(self, sql: str, params: Sequence[Any] = ()) -> int:
        """Run a write statement; returns lastrowid (inserts) or rowcount."""
        with self._lock:
            cur = self._conn.execute(sql, params)
            self._conn.commit()
            return cur.lastrowid if sql.lstrip().upper().startswith("INSERT") else cur.rowcount

    def executemany(self, sql: str, rows: Iterable[Sequence[Any]]) -> None:
        with self._lock:
            self._conn.executemany(sql, rows)
            self._conn.commit()

    def query(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, params).fetchall()]

    def query_one(self, sql: str, params: Sequence[Any] = ()) -> dict[str, Any] | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def close(self) -> None:
        with self._lock:
            self._conn.close()
