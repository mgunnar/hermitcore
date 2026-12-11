"""Bridge HexagonalStaticAuditStage with AuditConsolidator/SARIF and inspect pipeline seam files.

Creates:
- src/hermitcore/application/hexagonal_consolidator_bridge.py
- tests/unit/test_tdd_hexagonal_consolidator_bridge.py
"""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]

BRIDGE_MODULE_CODE = r'''"""Application bridge integrating HexagonalStaticAuditStage with AuditConsolidator and SARIF output.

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
'''

BRIDGE_TEST_CODE = r'''"""TDD unit and integration tests for Hexagonal -> AuditConsolidator & SARIF bridge."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import cast

from hermitcore.application.hexagonal_audit_stage import HexagonalAuditStageConfig
from hermitcore.application.hexagonal_consolidator_bridge import (
    execute_and_consolidate_hexagonal_stage,
    export_audit_result_to_sarif,
)
from hermitcore.config import AuditConfig, RuleOverride
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.models.audit import AuditResult
from hermitcore.rules import load_catalog
from tests.fixtures.workspace_harness import SyntheticWorkspaceBuilder


def _make_consolidator(
    tmp_path: Path,
    rule_overrides: dict[str, RuleOverride] | None = None,
) -> tuple[AuditConsolidator, AuditResult]:
    config = AuditConfig(rule_overrides=rule_overrides or {})
    catalog = load_catalog(config)
    blank_result = cast(
        AuditResult,
        SimpleNamespace(
            findings=[],
            dependency_edges=[],
            unresolved_references=[],
            component_sections=[],
        ),
    )
    consolidator = AuditConsolidator(result=blank_result, config=config, catalog=catalog)
    return (consolidator, blank_result)


class TestHexagonalConsolidatorBridge:
    """Verify rule filtering, severity overrides, deduplication, and SARIF export."""

    def test_merges_findings_into_consolidator_and_respects_rule_overrides(
        self,
        tmp_path: Path,
    ) -> None:
        workspace = (
            SyntheticWorkspaceBuilder(tmp_path / "legacy_src")
            .add_utf8_file(
                "src/unsafe.cpp",
                (
                    "#include <memory>\n"
                    "void copy_data(const char* src) {\n"
                    "    std::auto_ptr<int> ptr(new int(5));\n"
                    "    char buf[16];\n"
                    "    strcpy(buf, src);\n"
                    "}\n"
                ),
            )
            .build()
        )

        overrides = {
            "CPP98-AUTO-PTR": RuleOverride(enabled=False),
            "CWE-120": RuleOverride(enabled=True, severity="Critical"),
        }
        consolidator, result = _make_consolidator(tmp_path, rule_overrides=overrides)
        stage_cfg = HexagonalAuditStageConfig(enable_ast_parsing=False, max_workers=1)

        _outcome, summary = execute_and_consolidate_hexagonal_stage(
            workspace_root=workspace,
            consolidator=consolidator,
            config=stage_cfg,
        )

        assert summary.evaluated_units == 1
        assert summary.emitted_findings == 2
        assert summary.skipped_disabled_rules == 1
        assert summary.accepted_findings == 1

        assert len(result.findings) == 1
        assert result.findings[0].rule_id == "CWE-120"
        assert result.findings[0].severity == "Critical"

    def test_exports_consolidated_findings_to_sarif_report_file(self, tmp_path: Path) -> None:
        workspace = (
            SyntheticWorkspaceBuilder(tmp_path / "repo")
            .add_utf8_file("include/no_guard.h", "struct RawHeader { int id; };\n")
            .build()
        )
        run_dir = tmp_path / "audit_run_001"
        run_dir.mkdir()

        consolidator, result = _make_consolidator(tmp_path)
        stage_cfg = HexagonalAuditStageConfig(enable_ast_parsing=False, max_workers=1)

        execute_and_consolidate_hexagonal_stage(
            workspace_root=workspace,
            consolidator=consolidator,
            config=stage_cfg,
        )

        sarif_path = export_audit_result_to_sarif(
            audit_result=result,
            run_dir=run_dir,
            audited_roots=[workspace],
        )

        assert sarif_path == run_dir / "sarif" / "hermitcore_report.sarif"
        assert sarif_path.exists()
        payload = json.loads(sarif_path.read_text(encoding="utf-8"))
        assert payload["version"] == "2.1.0"
        assert payload["runs"][0]["results"][0]["ruleId"] == "INC-MISSING-GUARD"
'''


def _print_seam_files() -> None:
    schema_path = PROJECT_ROOT / "artifacts" / "domain_models_schema.json"
    if schema_path.exists():
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        comp_sec = schema.get("dataclasses", {}).get("hermitcore.models.audit.ComponentSection")
        if comp_sec is not None:
            print("\n=== ComponentSection Schema ===")
            print(json.dumps(comp_sec, indent=2))

    seam_files = (
        "src/hermitcore/analyzers/orchestrator.py",
        "src/hermitcore/reporting/writer.py",
        "src/hermitcore/validator.py",
    )
    for rel_path in seam_files:
        full_path = PROJECT_ROOT / rel_path
        print(f"\n==================== {rel_path} ====================")
        print(full_path.read_text(encoding="utf-8"))


def main() -> None:
    targets: list[tuple[Path, str]] = [
        (
            PROJECT_ROOT / "src" / "hermitcore" / "application" / "hexagonal_consolidator_bridge.py",
            BRIDGE_MODULE_CODE,
        ),
        (
            PROJECT_ROOT / "tests" / "unit" / "test_tdd_hexagonal_consolidator_bridge.py",
            BRIDGE_TEST_CODE,
        ),
    ]
    for path, content in targets:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        print(f"Wrote -> {path.relative_to(PROJECT_ROOT)}")

    _print_seam_files()


if __name__ == "__main__":
    main()