"""SQLite database initialization and connection helpers for NetShield."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

import config

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_type TEXT NOT NULL,
    target_input TEXT NOT NULL,
    normalized_target TEXT NOT NULL,
    scope_label TEXT NOT NULL,
    port_spec TEXT NOT NULL,
    engine_used TEXT NOT NULL,
    authorization_confirmed INTEGER NOT NULL CHECK (authorization_confirmed IN (0, 1)),
    authorized_by TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    summary_json TEXT NOT NULL DEFAULT '{}',
    error_message TEXT
);

CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    ip_address TEXT NOT NULL,
    hostname TEXT NOT NULL DEFAULT '',
    mac_address TEXT NOT NULL DEFAULT '',
    vendor TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    latency_ms REAL,
    os_guess TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS ports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    ip_address TEXT NOT NULL,
    port_number INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    state TEXT NOT NULL,
    service_name TEXT NOT NULL DEFAULT '',
    product TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    extra_info TEXT NOT NULL DEFAULT '',
    banner TEXT NOT NULL DEFAULT '',
    exposure_category TEXT NOT NULL,
    risk_note TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    host_id INTEGER REFERENCES hosts(id) ON DELETE CASCADE,
    port_id INTEGER REFERENCES ports(id) ON DELETE CASCADE,
    ip_address TEXT NOT NULL,
    port_number INTEGER,
    protocol TEXT NOT NULL DEFAULT '',
    service_name TEXT NOT NULL DEFAULT '',
    detected_version TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,
    cve_id TEXT NOT NULL DEFAULT '',
    cvss_score REAL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    severity_reason TEXT NOT NULL,
    evidence TEXT NOT NULL,
    issue_meaning TEXT NOT NULL,
    why_dangerous TEXT NOT NULL,
    potential_impact TEXT NOT NULL,
    remediation_steps TEXT NOT NULL,
    verification_steps TEXT NOT NULL,
    reference_url TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT 'local-operator'
);

CREATE TABLE IF NOT EXISTS cve_cache (
    cache_key TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    cached_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_hosts_scan_id ON hosts(scan_id);
CREATE INDEX IF NOT EXISTS idx_ports_scan_id ON ports(scan_id);
CREATE INDEX IF NOT EXISTS idx_vulns_scan_id ON vulnerabilities(scan_id);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp DESC);
"""


def get_connection(db_path: str | Path | None = None) -> sqlite3.Connection:
    """Open a SQLite connection with foreign keys and Row factory enabled."""
    target_path = Path(db_path) if db_path else Path(config.DATABASE_PATH)
    target_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target_path), timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


@contextmanager
def db_session(db_path: str | Path | None = None) -> Iterator[sqlite3.Connection]:
    """Transactional database context manager."""
    conn = get_connection(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: str | Path | None = None) -> None:
    """Create all NetShield database tables and indexes safely."""
    with db_session(db_path) as conn:
        conn.executescript(SCHEMA_SQL)
