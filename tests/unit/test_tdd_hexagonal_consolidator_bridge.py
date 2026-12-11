"""TDD unit and integration tests for Hexagonal -> AuditConsolidator & SARIF bridge."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import cast

from hermitcore.analyzers.unit_rule_stage import HexagonalAuditStageConfig
from hermitcore.analyzers.unit_rule_stage import execute_and_consolidate_hexagonal_stage
from hermitcore.reporting.sarif_report import export_audit_result_to_sarif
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
            "CWE-120": RuleOverride(enabled=True, severity_override="Critical"),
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
