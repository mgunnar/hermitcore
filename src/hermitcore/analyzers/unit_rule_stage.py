"""Normalized unit-rule static analysis stage and consolidator integration.

Coordinates read-only file ingestion, source normalization, deterministic parallel rule
execution with optional content-addressed caching, and consolidation into AuditConsolidator.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import dataclasses
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

from hermitcore.analyzers.rules import get_registered_unit_rules
from hermitcore.config import AuditConfig
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.core.finding_draft_adapter import convert_drafts_to_findings
from hermitcore.core.pipeline_contracts import (
    IncrementalCachePort,
    NormalizedSourceUnit,
    ParseDiagnostic,
    RuleEvaluationContext,
    UnitRuleEvaluatorPort,
)
from hermitcore.core.unit_rule_engine import DeterministicUnitRuleEngine
from hermitcore.discovery.source_normalizer import (
    LegacySourceUnitNormalizer,
    detect_source_language,
)
from hermitcore.languages.common.lexer import LexicalScanArtifacts
from hermitcore.models.audit import AuditResult, ComponentSection
from hermitcore.models.finding import Finding
from hermitcore.reporting.sarif_report import build_sarif_payload

DEFAULT_IGNORED_DIRECTORIES: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "__pycache__",
        "node_modules",
        "build",
        "dist",
        "out",
        "Debug",
        "Release",
        "x64",
        "x86",
    }
)

DEFAULT_HEXAGONAL_RULES: tuple[UnitRuleEvaluatorPort, ...] = get_registered_unit_rules()


@dataclass(frozen=True, slots=True)
class HexagonalAuditStageConfig:
    """Immutable configuration governing the unit-rule static analysis stage."""

    target_standard: str = "c++17"
    migration_profile: str = "vs2005_to_modern"
    enabled_rule_ids: frozenset[str] = field(default_factory=frozenset)
    compiler_defines: dict[str, str] = field(default_factory=dict)
    max_workers: int = 4
    enable_ast_parsing: bool = True
    rule_catalog_version: str = "1.0.0"
    tool_version: str = "0.2.0"
    ignored_directories: frozenset[str] = DEFAULT_IGNORED_DIRECTORIES
    include_sarif: bool = True


@dataclass(frozen=True, slots=True)
class HexagonalAuditStageOutcome:
    """Deterministic aggregate output produced by HexagonalStaticAuditStage."""

    findings: tuple[Finding, ...]
    diagnostics: tuple[ParseDiagnostic, ...]
    evaluated_units: int
    cache_hits: int
    cache_misses: int
    sarif_payload: dict[str, Any]


@dataclass(frozen=True, slots=True)
class ConsolidatedHexagonalSummary:
    """Metrics describing findings merged from HexagonalStaticAuditStage into AuditConsolidator."""

    evaluated_units: int
    cache_hits: int
    cache_misses: int
    emitted_findings: int
    accepted_findings: int
    skipped_disabled_rules: int
    diagnostics_count: int


def _encode_cached_lines(lines: Sequence[str]) -> bytes:
    """Serialize in-memory source lines deterministically to UTF-8 bytes without disk I/O."""
    if not lines:
        return b""
    return ("\n".join(lines) + "\n").encode("utf-8")


@dataclass(frozen=True, slots=True)
class HexagonalStaticAuditStage:
    """Stateless service executing normalized unit ingestion and deterministic rule evaluation."""

    rules: tuple[UnitRuleEvaluatorPort, ...] = DEFAULT_HEXAGONAL_RULES
    cache: IncrementalCachePort | None = None

    def run_on_workspace(
        self,
        workspace_root: Path,
        config: HexagonalAuditStageConfig | None = None,
        candidate_relative_paths: Sequence[str] | None = None,
        cached_raw_lines_by_path: Mapping[str, Sequence[str]] | None = None,
    ) -> HexagonalAuditStageOutcome:
        """Analyze supported source files under `workspace_root` in strictly read-only mode."""
        effective_config = config or HexagonalAuditStageConfig()
        resolved_root = workspace_root.resolve()

        rel_paths = (
            self._filter_explicit_paths(candidate_relative_paths, effective_config.ignored_directories)
            if candidate_relative_paths is not None
            else self._discover_supported_files(resolved_root, effective_config.ignored_directories)
        )

        normalizer = LegacySourceUnitNormalizer(enable_ast_parsing=effective_config.enable_ast_parsing)
        units: list[NormalizedSourceUnit] = []
        io_diagnostics: list[ParseDiagnostic] = []

        for rel_path in rel_paths:
            unit, read_diag = self._ingest_single_file(
                resolved_root,
                rel_path,
                normalizer,
                cached_raw_lines_by_path=cached_raw_lines_by_path,
            )
            if read_diag is not None:
                io_diagnostics.append(read_diag)
            elif unit is not None:
                units.append(unit)

        active_rules = self._select_active_rules(effective_config.enabled_rule_ids)
        rule_context = RuleEvaluationContext(
            target_standard=effective_config.target_standard,
            migration_profile=effective_config.migration_profile,
            enabled_rule_ids=frozenset(rule.rule_id for rule in active_rules),
            compiler_defines=dict(effective_config.compiler_defines),
        )

        engine = DeterministicUnitRuleEngine(
            rules=active_rules,
            rule_catalog_version=effective_config.rule_catalog_version,
            cache=self.cache,
            max_workers=effective_config.max_workers,
        )
        engine_report = engine.evaluate_units(units, rule_context)

        domain_findings = tuple(
            convert_drafts_to_findings(engine_report.findings, workspace_root=resolved_root)
        )
        all_diagnostics = tuple(
            sorted(
                (*io_diagnostics, *engine_report.diagnostics),
                key=lambda diag: (diag.relative_path, diag.line, diag.stage, diag.message),
            )
        )

        sarif_doc = (
            build_sarif_payload(
                cast(AuditResult, SimpleNamespace(findings=list(domain_findings))),
                tool_version=effective_config.tool_version,
            )
            if effective_config.include_sarif
            else {}
        )

        return HexagonalAuditStageOutcome(
            findings=domain_findings,
            diagnostics=all_diagnostics,
            evaluated_units=engine_report.evaluated_units,
            cache_hits=engine_report.cache_hits,
            cache_misses=engine_report.cache_misses,
            sarif_payload=sarif_doc,
        )

    def _select_active_rules(
        self,
        enabled_rule_ids: frozenset[str],
    ) -> tuple[UnitRuleEvaluatorPort, ...]:
        if not enabled_rule_ids:
            return self.rules
        return tuple(rule for rule in self.rules if rule.rule_id in enabled_rule_ids)

    def _is_ignored_relative_path(self, rel_posix: str, ignored_dirs: frozenset[str]) -> bool:
        parts = Path(rel_posix).parts[:-1]
        return any(part in ignored_dirs for part in parts)

    def _filter_explicit_paths(
        self,
        candidate_paths: Sequence[str],
        ignored_dirs: frozenset[str],
    ) -> list[str]:
        accepted: list[str] = []
        for raw_rel in sorted(set(candidate_paths)):
            rel_posix = raw_rel.replace("\\", "/")
            if self._is_ignored_relative_path(rel_posix, ignored_dirs):
                continue
            if detect_source_language(rel_posix) != "unknown":
                accepted.append(rel_posix)
        return accepted

    def _discover_supported_files(
        self,
        resolved_root: Path,
        ignored_dirs: frozenset[str],
    ) -> list[str]:
        if not resolved_root.exists() or not resolved_root.is_dir():
            return []

        discovered: list[str] = []
        for path in resolved_root.rglob("*"):
            if not path.is_file():
                continue
            rel_posix = path.relative_to(resolved_root).as_posix()
            if self._is_ignored_relative_path(rel_posix, ignored_dirs):
                continue
            if detect_source_language(rel_posix) != "unknown":
                discovered.append(rel_posix)

        return sorted(discovered)

    def _ingest_single_file(
        self,
        resolved_root: Path,
        rel_posix: str,
        normalizer: LegacySourceUnitNormalizer,
        cached_raw_lines_by_path: Mapping[str, Sequence[str]] | None = None,
    ) -> tuple[NormalizedSourceUnit | None, ParseDiagnostic | None]:
        candidate_path = (resolved_root / rel_posix).resolve()
        try:
            candidate_path.relative_to(resolved_root)
        except ValueError:
            return (
                None,
                ParseDiagnostic(
                    relative_path=rel_posix,
                    stage="discovery",
                    message="Blocked path traversal outside audited workspace root.",
                    line=1,
                    recoverable=False,
                ),
            )

        if cached_raw_lines_by_path:
            cached_lines = cached_raw_lines_by_path.get(str(candidate_path))
            if cached_lines is None:
                cached_lines = cached_raw_lines_by_path.get(rel_posix)
            if cached_lines is not None:
                return (normalizer.normalize(rel_posix, _encode_cached_lines(cached_lines)), None)

        try:
            raw_bytes = candidate_path.read_bytes()
        except OSError as exc:
            return (
                None,
                ParseDiagnostic(
                    relative_path=rel_posix,
                    stage="io",
                    message=f"Unreadable source file skipped safely: {exc}",
                    line=1,
                    recoverable=True,
                ),
            )

        return (normalizer.normalize(rel_posix, raw_bytes), None)


def execute_and_consolidate_hexagonal_stage(
    workspace_root: Path,
    consolidator: AuditConsolidator,
    *,
    stage: HexagonalStaticAuditStage | None = None,
    config: HexagonalAuditStageConfig | None = None,
    candidate_relative_paths: Sequence[str] | None = None,
    cached_raw_lines_by_path: Mapping[str, Sequence[str]] | None = None,
) -> tuple[HexagonalAuditStageOutcome, ConsolidatedHexagonalSummary]:
    """Run HexagonalStaticAuditStage and merge enabled findings into `consolidator`."""
    active_stage = stage or HexagonalStaticAuditStage()
    outcome = active_stage.run_on_workspace(
        workspace_root=workspace_root,
        config=config,
        candidate_relative_paths=candidate_relative_paths,
        cached_raw_lines_by_path=cached_raw_lines_by_path,
    )

    accepted_count = 0
    skipped_disabled = 0

    for finding in outcome.findings:
        if not consolidator.is_rule_enabled(finding.rule_id):
            skipped_disabled += 1
            continue

        resolved_severity = consolidator.effective_severity(finding.rule_id, finding.severity)
        adjusted_finding: Finding = (
            dataclasses.replace(finding, severity=resolved_severity)
            if resolved_severity != finding.severity
            else finding
        )
        stored = consolidator.add_finding(adjusted_finding)
        if stored is not None:
            accepted_count += 1

    summary = ConsolidatedHexagonalSummary(
        evaluated_units=outcome.evaluated_units,
        cache_hits=outcome.cache_hits,
        cache_misses=outcome.cache_misses,
        emitted_findings=len(outcome.findings),
        accepted_findings=accepted_count,
        skipped_disabled_rules=skipped_disabled,
        diagnostics_count=len(outcome.diagnostics),
    )
    return (outcome, summary)


def build_default_hexagonal_stage(
    rules: tuple[UnitRuleEvaluatorPort, ...] | None = None,
    cache: IncrementalCachePort | None = None,
) -> HexagonalStaticAuditStage:
    """Factory creating a HexagonalStaticAuditStage with optional rule and cache overrides."""
    if rules is None:
        return HexagonalStaticAuditStage(cache=cache)
    return HexagonalStaticAuditStage(rules=rules, cache=cache)


def run_default_unit_rule_stage(
    root: Path,
    config: AuditConfig,
    result: AuditResult,
    consolidator: AuditConsolidator,
    context: AnalysisContext | None = None,
) -> ConsolidatedHexagonalSummary:
    """Execute the non-overlapping normalized unit rules and register their summary section."""
    discovered_rel_paths = [df.relative_path for df in result.discovered_files] if result.discovered_files else None
    cached_lines: Mapping[str, Sequence[str]] | None = None
    if context is not None:
        lex_art = context.shared_artifacts.get("c_family_lexical")
        if isinstance(lex_art, LexicalScanArtifacts) and lex_art.raw_lines_by_file:
            cached_lines = lex_art.raw_lines_by_file

    stage_cfg = HexagonalAuditStageConfig(
        target_standard=getattr(config, "target_standard", "c++17") or "c++17",
        enabled_rule_ids=frozenset({"INC-MISSING-GUARD"}),
        enable_ast_parsing=False,
        include_sarif=False,
    )
    _outcome, summary = execute_and_consolidate_hexagonal_stage(
        workspace_root=root,
        consolidator=consolidator,
        config=stage_cfg,
        candidate_relative_paths=discovered_rel_paths,
        cached_raw_lines_by_path=cached_lines,
    )
    consolidator.add_section(
        ComponentSection(
            component_id="core.hexagonal_rules",
            dimension="core",
            display_name="Hexagonal Decoupled Rule Engine",
            summary=(
                f"Evaluated {summary.evaluated_units} normalized unit(s); "
                f"consolidated {summary.accepted_findings} finding(s)."
            ),
            detected=summary.accepted_findings > 0,
            metrics={
                "evaluated_units": summary.evaluated_units,
                "accepted_findings": summary.accepted_findings,
                "cache_hits": summary.cache_hits,
                "cache_misses": summary.cache_misses,
                "diagnostics_count": summary.diagnostics_count,
            },
        )
    )
    return summary
