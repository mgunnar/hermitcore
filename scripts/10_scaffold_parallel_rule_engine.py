"""Scaffold deterministic parallel unit rule engine, SQLite incremental cache, and TDD tests.

Creates:
- src/hermitcore/core/unit_rule_engine.py
- src/hermitcore/adapters/cache/__init__.py
- src/hermitcore/adapters/cache/sqlite_cache.py
- tests/unit/test_tdd_unit_rule_engine.py
"""

from __future__ import annotations

from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]

UNIT_RULE_ENGINE_CODE = r'''"""Deterministic, parallel rule evaluation engine with content-addressed caching.

Executes stateless UnitRuleEvaluatorPort rules over NormalizedSourceUnit artifacts,
isolating per-rule exceptions into recoverable diagnostics and guaranteeing canonical
output ordering regardless of worker scheduling.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from hermitcore.core.incremental_cache import compute_unit_cache_key
from hermitcore.core.pipeline_contracts import (
    IncrementalCachePort,
    NormalizedSourceUnit,
    ParseDiagnostic,
    RuleEvaluationContext,
    RuleFindingDraft,
    UnitRuleEvaluatorPort,
    sort_findings_deterministically,
)


def compute_context_fingerprint(context: RuleEvaluationContext) -> str:
    """Compute a deterministic SHA-256 fingerprint for a RuleEvaluationContext."""
    canonical_payload = json.dumps(
        {
            "target_standard": context.target_standard,
            "migration_profile": context.migration_profile,
            "enabled_rule_ids": sorted(context.enabled_rule_ids),
            "compiler_defines": sorted(context.compiler_defines.items()),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical_payload).hexdigest()


@dataclass(slots=True)
class InMemoryIncrementalCache:
    """Thread-safe in-memory IncrementalCachePort implementation for single-run and TDD use."""

    _entries: dict[str, tuple[RuleFindingDraft, ...]] = field(default_factory=dict)

    def lookup(self, cache_key: str) -> tuple[RuleFindingDraft, ...] | None:
        """Return cached finding drafts for `cache_key`, or None on miss."""
        return self._entries.get(cache_key)

    def store(self, cache_key: str, findings: tuple[RuleFindingDraft, ...]) -> None:
        """Store immutable finding drafts under `cache_key`."""
        self._entries[cache_key] = tuple(findings)

    def __len__(self) -> int:
        return len(self._entries)


@dataclass(frozen=True, slots=True)
class UnitEngineExecutionReport:
    """Immutable aggregate result emitted by DeterministicUnitRuleEngine."""

    findings: tuple[RuleFindingDraft, ...]
    cache_hits: int
    cache_misses: int
    evaluated_units: int
    diagnostics: tuple[ParseDiagnostic, ...] = ()


@dataclass(frozen=True, slots=True)
class DeterministicUnitRuleEngine:
    """Parallel-capable, deterministic rule evaluator over NormalizedSourceUnit collections."""

    rules: tuple[UnitRuleEvaluatorPort, ...]
    rule_catalog_version: str = "1.0.0"
    cache: IncrementalCachePort | None = None
    max_workers: int = 4

    def evaluate_units(
        self,
        units: Sequence[NormalizedSourceUnit],
        context: RuleEvaluationContext,
    ) -> UnitEngineExecutionReport:
        """Evaluate all normalized units deterministically with optional parallel workers and caching."""
        if not units:
            return UnitEngineExecutionReport(
                findings=(),
                cache_hits=0,
                cache_misses=0,
                evaluated_units=0,
                diagnostics=(),
            )

        config_fingerprint = compute_context_fingerprint(context)

        def _run_unit(
            unit: NormalizedSourceUnit,
        ) -> tuple[tuple[RuleFindingDraft, ...], bool, tuple[ParseDiagnostic, ...]]:
            return self._evaluate_single_unit(unit, context, config_fingerprint)

        worker_count = min(max(1, self.max_workers), len(units))
        if worker_count == 1:
            batch_results = [_run_unit(unit) for unit in units]
        else:
            with ThreadPoolExecutor(max_workers=worker_count) as executor:
                batch_results = list(executor.map(_run_unit, units))

        all_findings: list[RuleFindingDraft] = []
        all_diagnostics: list[ParseDiagnostic] = []
        cache_hits = 0
        cache_misses = 0

        for unit_findings, was_hit, unit_diagnostics in batch_results:
            all_findings.extend(unit_findings)
            all_diagnostics.extend(unit_diagnostics)
            if was_hit:
                cache_hits += 1
            else:
                cache_misses += 1

        ordered_findings = tuple(sort_findings_deterministically(all_findings))
        ordered_diagnostics = tuple(
            sorted(
                all_diagnostics,
                key=lambda diag: (diag.relative_path, diag.line, diag.stage, diag.message),
            )
        )

        return UnitEngineExecutionReport(
            findings=ordered_findings,
            cache_hits=cache_hits,
            cache_misses=cache_misses,
            evaluated_units=len(units),
            diagnostics=ordered_diagnostics,
        )

    def _evaluate_single_unit(
        self,
        unit: NormalizedSourceUnit,
        context: RuleEvaluationContext,
        config_fingerprint: str,
    ) -> tuple[tuple[RuleFindingDraft, ...], bool, tuple[ParseDiagnostic, ...]]:
        cache_key = compute_unit_cache_key(
            content_sha256=unit.content_sha256,
            rule_catalog_version=self.rule_catalog_version,
            config_fingerprint=config_fingerprint,
        )

        if self.cache is not None:
            cached = self.cache.lookup(cache_key)
            if cached is not None:
                return (cached, True, ())

        unit_findings: list[RuleFindingDraft] = []
        unit_diagnostics: list[ParseDiagnostic] = []
        had_rule_failure = False

        for rule in self.rules:
            try:
                emitted = rule.evaluate(unit, context)
                unit_findings.extend(emitted)
            except Exception as exc:  # noqa: BLE001
                had_rule_failure = True
                unit_diagnostics.append(
                    ParseDiagnostic(
                        relative_path=unit.relative_path,
                        stage=f"rule:{rule.rule_id}",
                        message=f"Rule '{rule.rule_id}' raised recoverable error: {exc}",
                        line=1,
                        recoverable=True,
                    )
                )

        sorted_unit_findings = tuple(sort_findings_deterministically(unit_findings))

        if self.cache is not None and not had_rule_failure:
            self.cache.store(cache_key, sorted_unit_findings)

        return (sorted_unit_findings, False, tuple(unit_diagnostics))
'''

SQLITE_CACHE_CODE = r'''"""SQLite-backed incremental cache adapter for cross-run deterministic static analysis."""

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
'''

TDD_ENGINE_TEST_CODE = r'''"""TDD suite for DeterministicUnitRuleEngine, parallel determinism, caching, and fault isolation."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import pytest

from hermitcore.adapters.cache.sqlite_cache import SqliteIncrementalCache
from hermitcore.analyzers.rules.include_hygiene_rules import (
    MissingHeaderIncludeGuardRule,
    WindowsBackslashIncludeRule,
)
from hermitcore.core.pipeline_contracts import (
    IncrementalCachePort,
    NormalizedSourceUnit,
    RuleEvaluationContext,
    RuleFindingDraft,
)
from hermitcore.core.unit_rule_engine import DeterministicUnitRuleEngine, InMemoryIncrementalCache
from hermitcore.discovery.source_normalizer import LegacySourceUnitNormalizer
from hermitcore.util.safe_paths import UnsafePathError


def _context(standard: str = "c++17") -> RuleEvaluationContext:
    return RuleEvaluationContext(
        target_standard=standard,
        migration_profile="vs2005_to_modern",
        enabled_rule_ids=frozenset({"INC-BACKSLASH-PATH", "INC-MISSING-GUARD"}),
    )


def _sample_units() -> list[NormalizedSourceUnit]:
    normalizer = LegacySourceUnitNormalizer(enable_ast_parsing=False)
    return [
        normalizer.normalize(
            "src/z_last.cpp",
            b'#include "legacy\\\\win_api.h"\nint z = 1;\n',
        ),
        normalizer.normalize(
            "include/a_first.h",
            b'#include "sub\\\\types.h"\nstruct Packet { int id; };\n',
        ),
        normalizer.normalize(
            "include/clean.hpp",
            b"#pragma once\n#include <cstdint>\nstruct Clean { uint32_t v; };\n",
        ),
    ]


@dataclass(slots=True)
class _SpyRule:
    """Test double counting rule invocations to verify incremental cache short-circuiting."""

    rule_id: str = "SPY-RULE"
    supported_languages: frozenset[str] = frozenset({"c", "cpp"})
    calls: list[str] = field(default_factory=list)

    def evaluate(
        self,
        unit: NormalizedSourceUnit,
        context: RuleEvaluationContext,
    ) -> tuple[RuleFindingDraft, ...]:
        self.calls.append(unit.relative_path)
        return ()


@dataclass(frozen=True, slots=True)
class _CrashingRule:
    """Test double simulating an unexpected rule failure on a malformed unit."""

    rule_id: str = "CRASHING-RULE"
    supported_languages: frozenset[str] = frozenset({"c", "cpp"})

    def evaluate(
        self,
        unit: NormalizedSourceUnit,
        context: RuleEvaluationContext,
    ) -> tuple[RuleFindingDraft, ...]:
        if unit.relative_path == "include/a_first.h":
            raise RuntimeError("Simulated AST traversal failure")
        return ()


class TestParallelDeterminism:
    """Verify multi-worker execution yields identical ordered output to single-worker execution."""

    def test_parallel_and_sequential_runs_produce_identical_findings(self) -> None:
        units = _sample_units()
        rules = (WindowsBackslashIncludeRule(), MissingHeaderIncludeGuardRule())
        ctx = _context()

        seq_report = DeterministicUnitRuleEngine(rules=rules, max_workers=1).evaluate_units(units, ctx)
        par_report = DeterministicUnitRuleEngine(rules=rules, max_workers=4).evaluate_units(units, ctx)

        assert par_report.findings == seq_report.findings
        assert len(par_report.findings) == 3
        assert [f.location.relative_path for f in par_report.findings] == [
            "include/a_first.h",
            "include/a_first.h",
            "src/z_last.cpp",
        ]


class TestIncrementalCaching:
    """Verify cache hits, selective invalidation, and SQLite persistence safety."""

    def test_cache_skips_unchanged_units_and_invalidates_only_modified_file(self) -> None:
        units = _sample_units()
        spy = _SpyRule()
        cache = InMemoryIncrementalCache()
        assert isinstance(cache, IncrementalCachePort)

        engine = DeterministicUnitRuleEngine(
            rules=(spy, WindowsBackslashIncludeRule()),
            rule_catalog_version="1.0.0",
            cache=cache,
            max_workers=2,
        )

        first = engine.evaluate_units(units, _context())
        assert first.cache_hits == 0
        assert first.cache_misses == 3
        assert len(spy.calls) == 3

        second = engine.evaluate_units(units, _context())
        assert second.cache_hits == 3
        assert second.cache_misses == 0
        assert len(spy.calls) == 3
        assert second.findings == first.findings

        # Modify only one file; the other 2 must remain cache hits.
        normalizer = LegacySourceUnitNormalizer(enable_ast_parsing=False)
        modified_units = [
            units[0],
            units[1],
            normalizer.normalize("include/clean.hpp", b"#pragma once\nstruct Modified {};\n"),
        ]
        third = engine.evaluate_units(modified_units, _context())
        assert third.cache_hits == 2
        assert third.cache_misses == 1
        assert spy.calls[-1] == "include/clean.hpp"

        # Bumping rule catalog version invalidates all entries.
        upgraded_engine = DeterministicUnitRuleEngine(
            rules=(spy, WindowsBackslashIncludeRule()),
            rule_catalog_version="1.1.0",
            cache=cache,
            max_workers=2,
        )
        fourth = upgraded_engine.evaluate_units(modified_units, _context())
        assert fourth.cache_hits == 0
        assert fourth.cache_misses == 3

    def test_sqlite_incremental_cache_persists_across_instances_and_blocks_audited_root(
        self,
        tmp_path: Path,
    ) -> None:
        audited_root = tmp_path / "legacy_workspace"
        audited_root.mkdir()

        with pytest.raises(UnsafePathError):
            SqliteIncrementalCache(audited_root / "cache.sqlite", authorized_roots=[audited_root])

        cache_dir = tmp_path / "external_cache"
        cache_dir.mkdir()
        db_path = cache_dir / "hermitcore_cache.sqlite"

        units = _sample_units()
        rules = (WindowsBackslashIncludeRule(), MissingHeaderIncludeGuardRule())

        cache_run_1 = SqliteIncrementalCache(db_path, authorized_roots=[audited_root])
        report_1 = DeterministicUnitRuleEngine(rules=rules, cache=cache_run_1, max_workers=2).evaluate_units(
            units, _context()
        )
        assert report_1.cache_misses == 3

        cache_run_2 = SqliteIncrementalCache(db_path, authorized_roots=[audited_root])
        report_2 = DeterministicUnitRuleEngine(rules=rules, cache=cache_run_2, max_workers=2).evaluate_units(
            units, _context()
        )
        assert report_2.cache_hits == 3
        assert report_2.findings == report_1.findings


class TestRuleFaultIsolation:
    """Verify a failing rule on one unit records a diagnostic without aborting or poisoning cache."""

    def test_crashing_rule_does_not_abort_batch_or_poison_cache(self) -> None:
        units = _sample_units()
        cache = InMemoryIncrementalCache()
        engine = DeterministicUnitRuleEngine(
            rules=(_CrashingRule(), WindowsBackslashIncludeRule()),
            cache=cache,
            max_workers=2,
        )

        report = engine.evaluate_units(units, _context())

        assert len(report.findings) == 2
        assert len(report.diagnostics) == 1
        assert report.diagnostics[0].relative_path == "include/a_first.h"
        assert report.diagnostics[0].recoverable is True
        # Only the 2 healthy units should be cached; the failed unit must not be cached.
        assert len(cache) == 2
'''


def main() -> None:
    targets: list[tuple[Path, str]] = [
        (PROJECT_ROOT / "src" / "hermitcore" / "core" / "unit_rule_engine.py", UNIT_RULE_ENGINE_CODE),
        (PROJECT_ROOT / "src" / "hermitcore" / "adapters" / "cache" / "__init__.py", '"""Incremental cache adapters."""\n'),
        (PROJECT_ROOT / "src" / "hermitcore" / "adapters" / "cache" / "sqlite_cache.py", SQLITE_CACHE_CODE),
        (PROJECT_ROOT / "tests" / "unit" / "test_tdd_unit_rule_engine.py", TDD_ENGINE_TEST_CODE),
    ]
    for path, content in targets:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        print(f"Wrote -> {path.relative_to(PROJECT_ROOT)}")


if __name__ == "__main__":
    main()