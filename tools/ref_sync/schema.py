"""SQLite schema definition for the offline `vuln_intel.sqlite` bundle."""

from __future__ import annotations

import sqlite3

VULN_INTEL_SCHEMA_VERSION = "1.0"
VULN_DB_FILENAME = "vuln_intel.sqlite"
VULN_MANIFEST_FILENAME = "manifest.json"

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    vuln_id TEXT PRIMARY KEY,
    cve_id TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'OSV',
    summary TEXT NOT NULL DEFAULT '',
    published TEXT NOT NULL DEFAULT '',
    modified TEXT NOT NULL DEFAULT '',
    cvss_version TEXT NOT NULL DEFAULT '',
    cvss_score REAL,
    cvss_vector TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT '',
    in_cisa_kev INTEGER NOT NULL DEFAULT 0,
    kev_date_added TEXT NOT NULL DEFAULT '',
    kev_due_date TEXT NOT NULL DEFAULT '',
    kev_ransomware_use TEXT NOT NULL DEFAULT '',
    cwe_ids_json TEXT NOT NULL DEFAULT '[]',
    official_locator TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS affected_ranges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vuln_id TEXT NOT NULL,
    ecosystem TEXT NOT NULL DEFAULT '',
    component TEXT NOT NULL,
    component_norm TEXT NOT NULL,
    introduced TEXT NOT NULL DEFAULT '',
    fixed TEXT NOT NULL DEFAULT '',
    last_affected TEXT NOT NULL DEFAULT '',
    exact_versions_json TEXT NOT NULL DEFAULT '[]',
    FOREIGN KEY (vuln_id) REFERENCES vulnerabilities(vuln_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_affected_component_norm ON affected_ranges(component_norm);
CREATE INDEX IF NOT EXISTS idx_affected_vuln_id ON affected_ranges(vuln_id);
CREATE INDEX IF NOT EXISTS idx_vuln_cve_id ON vulnerabilities(cve_id);
CREATE INDEX IF NOT EXISTS idx_vuln_kev ON vulnerabilities(in_cisa_kev);
"""


def init_vuln_db(conn: sqlite3.Connection) -> None:
    """Create all tables and indexes in a fresh `vuln_intel.sqlite` database."""
    conn.executescript(SCHEMA_SQL)
    conn.commit()
