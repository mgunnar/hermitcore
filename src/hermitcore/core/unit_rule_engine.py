"""Deterministic, parallel rule evaluation engine with content-addressed caching.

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
