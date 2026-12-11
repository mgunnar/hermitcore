"""SQLite-backed incremental cache adapter for cross-run deterministic static analysis."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from hermitcore.core.incremental_cache import deserialize_finding_drafts, serialize_finding_drafts
from hermitcore.core.pipeline_contracts import RuleFindingDraft
from hermitcore.util.safe_paths import validate_output_outside_roots

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS unit_findings_cache (
    cache_key TEXT PRIMARY KEY,
    findings_json TEXT NOT NULL
);
"""


class SqliteIncrementalCache:
    """Persistent IncrementalCachePort backed by Python's standard library sqlite3."""

    def __init__(self, database_path: Path, authorized_roots: list[Path] | None = None) -> None:
        if authorized_roots:
            validate_output_outside_roots(database_path.parent, authorized_roots)
        self._database_path = database_path
        with self._connect() as conn:
            conn.execute(_SCHEMA_SQL)

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(str(self._database_path))

    def lookup(self, cache_key: str) -> tuple[RuleFindingDraft, ...] | None:
        """Return cached finding drafts for `cache_key`, or None on miss."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT findings_json FROM unit_findings_cache WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
        if row is None:
            return None
        return deserialize_finding_drafts(str(row[0]))

    def store(self, cache_key: str, findings: tuple[RuleFindingDraft, ...]) -> None:
        """Insert or replace serialized finding drafts under `cache_key`."""
        serialized = serialize_finding_drafts(findings)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO unit_findings_cache (cache_key, findings_json)
                VALUES (?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET findings_json = excluded.findings_json
                """,
                (cache_key, serialized),
            )
