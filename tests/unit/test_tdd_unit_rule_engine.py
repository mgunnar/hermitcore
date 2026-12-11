"""TDD suite for DeterministicUnitRuleEngine, parallel determinism, caching, and fault isolation."""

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
