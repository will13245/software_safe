"""SQLite 存储：批次、漏洞、出现历史、人工复核。"""

from __future__ import annotations

import sqlite3
from pathlib import Path

DEFAULT_DB = Path(__file__).resolve().parent.parent / "data" / "findings.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS batches (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    name            TEXT NOT NULL UNIQUE,
    role            TEXT NOT NULL DEFAULT 'before',
    target          TEXT,
    scanner_version TEXT,
    report_sha256   TEXT,
    alert_count     INTEGER NOT NULL DEFAULT 0,
    instance_count  INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint       TEXT NOT NULL UNIQUE,
    plugin_id         TEXT NOT NULL,
    name              TEXT NOT NULL,
    risk              TEXT NOT NULL,
    risk_code         TEXT NOT NULL,
    confidence        TEXT,
    cwe_id            TEXT,
    description       TEXT,
    solution          TEXT,
    method            TEXT,
    origin            TEXT,
    path              TEXT,
    param             TEXT,
    status            TEXT NOT NULL DEFAULT 'New',
    owner             TEXT,
    fix_branch        TEXT,
    fix_commit        TEXT,
    disposition       TEXT,
    first_batch_id    INTEGER,
    last_batch_id     INTEGER,
    first_seen        TEXT,
    last_seen         TEXT,
    verified_batch_id INTEGER,
    FOREIGN KEY (first_batch_id) REFERENCES batches(id)
);

CREATE TABLE IF NOT EXISTS appearances (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL,
    batch_id   INTEGER NOT NULL,
    uri        TEXT,
    evidence   TEXT,
    risk       TEXT,
    risk_code  TEXT,
    UNIQUE (finding_id, batch_id, uri)
);

CREATE TABLE IF NOT EXISTS reviews (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id  INTEGER NOT NULL,
    verdict     TEXT NOT NULL,
    reviewer    TEXT,
    reason      TEXT,
    created_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE INDEX IF NOT EXISTS idx_appearances_batch ON appearances(batch_id);
"""


def connect(db_path: Path | str | None = None) -> sqlite3.Connection:
    target = Path(db_path) if db_path else DEFAULT_DB
    target.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(target), timeout=10.0, isolation_level=None)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA journal_mode = WAL")
    return connection


def init_schema(connection: sqlite3.Connection) -> None:
    connection.executescript(SCHEMA)
    # 兼容旧库：为 appearances 补充按批次记录的风险字段（风险可能随批次变化）
    columns = {
        row["name"]
        for row in connection.execute("PRAGMA table_info(appearances)").fetchall()
    }
    for name in ("risk", "risk_code"):
        if name not in columns:
            connection.execute(f"ALTER TABLE appearances ADD COLUMN {name} TEXT")
