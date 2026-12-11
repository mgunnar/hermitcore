"""Application bridge integrating HexagonalStaticAuditStage with AuditConsolidator and SARIF output.

Translates decoupled Hexagonal analysis outcomes into consolidated domain findings
while honoring rule enablement and severity overrides configured in AuditConsolidator.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Sequence
from pathlib import Path

from hermitcore.application.hexagonal_audit_stage import (
    HexagonalAuditStageConfig,
    HexagonalAuditStageOutcome,
    HexagonalStaticAuditStage,
)
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.pipeline_contracts import IncrementalCachePort, UnitRuleEvaluatorPort
from hermitcore.models.audit import AuditResult
from hermitcore.models.finding import Finding
from hermitcore.reporting.sarif_report import write_sarif_report


@dataclasses.dataclass(frozen=True, slots=True)
class ConsolidatedHexagonalSummary:
    """Metrics describing findings merged from HexagonalStaticAuditStage into AuditConsolidator."""

    evaluated_units: int
    cache_hits: int
    cache_misses: int
    emitted_findings: int
    accepted_findings: int
    skipped_disabled_rules: int
    diagnostics_count: int


def execute_and_consolidate_hexagonal_stage(
    workspace_root: Path,
    consolidator: AuditConsolidator,
    *,
    stage: HexagonalStaticAuditStage | None = None,
    config: HexagonalAuditStageConfig | None = None,
    candidate_relative_paths: Sequence[str] | None = None,
) -> tuple[HexagonalAuditStageOutcome, ConsolidatedHexagonalSummary]:
    """Run HexagonalStaticAuditStage and merge enabled findings into `consolidator`."""
    active_stage = stage or HexagonalStaticAuditStage()
    outcome = active_stage.run_on_workspace(
        workspace_root=workspace_root,
        config=config,
        candidate_relative_paths=candidate_relative_paths,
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


def export_audit_result_to_sarif(
    audit_result: AuditResult,
    run_dir: Path,
    audited_roots: list[Path],
    tool_version: str = "0.2.0",
) -> Path:
    """Write `sarif/hermitcore_report.sarif` inside `run_dir` after validating root boundaries."""
    sarif_subdir = run_dir / "sarif"
    return write_sarif_report(
        audit_result=audit_result,
        output_dir=sarif_subdir,
        authorized_roots=audited_roots,
        tool_version=tool_version,
    )
