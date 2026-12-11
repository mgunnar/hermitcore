"""Align EvidenceItem paths, prevent legacy/Hexagonal rule duplication, and fix RuleOverride field name.

Updates:
- src/hermitcore/core/finding_draft_adapter.py
- src/hermitcore/application/hexagonal_audit_stage.py
- src/hermitcore/analyzers/orchestrator.py
- tests/unit/test_tdd_hexagonal_consolidator_bridge.py
- tests/integration/test_hexagonal_pipeline_and_sarif_e2e.py
"""

from __future__ import annotations

from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]

FINDING_DRAFT_ADAPTER_CODE = r'''"""Explicit anti-corruption adapter translating RuleFindingDraft into domain Finding entities.

Maps normalized Hexagonal rule outputs onto the immutable schema defined in
`hermitcore.models.finding` without runtime reflection.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from hermitcore.core.pipeline_contracts import ConfidenceLevel, RuleFindingDraft, SeverityLevel
from hermitcore.models.finding import EvidenceItem, Finding

_DOMAIN_SEVERITY_BY_LEVEL: dict[SeverityLevel, str] = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Informational",
}

_DOMAIN_CONFIDENCE_BY_LEVEL: dict[ConfidenceLevel, str] = {
    "high": "High",
    "medium": "Medium",
    "low": "Low",
}


def normalize_severity_for_domain(raw_severity: SeverityLevel) -> str:
    """Translate a Hexagonal SeverityLevel to a canonical Finding severity."""
    return _DOMAIN_SEVERITY_BY_LEVEL[raw_severity]


def normalize_confidence_for_domain(raw_confidence: ConfidenceLevel) -> str:
    """Translate a Hexagonal ConfidenceLevel to a canonical Finding confidence."""
    return _DOMAIN_CONFIDENCE_BY_LEVEL[raw_confidence]


def _infer_category_from_draft(draft: RuleFindingDraft) -> str:
    if draft.cwe_ids or "security" in draft.tags:
        return "security"
    if "preprocessor" in draft.tags or "portability" in draft.tags:
        return "preprocessor_portability"
    if "cpp98" in draft.tags or "cpp17-blocker" in draft.tags:
        return "language_modernization"
    return "static_analysis"


def convert_draft_to_finding(
    draft: RuleFindingDraft,
    origin_component: str = "hexagonal_rule_engine",
    origin_dimension: str = "core",
    workspace_root: Path | None = None,
) -> Finding:
    """Convert a single pure RuleFindingDraft into a domain Finding entity."""
    if workspace_root is not None:
        evidence_path = str((workspace_root / draft.location.relative_path).resolve(strict=False))
    else:
        evidence_path = draft.location.relative_path

    end_line = draft.location.end_line if draft.location.end_line is not None else draft.location.line
    evidence_item = EvidenceItem(
        path=evidence_path,
        line_start=draft.location.line,
        line_end=end_line,
        snippet=draft.snippet,
        context=draft.location.symbol_name,
    )

    finding_id = f"{draft.rule_id}:{draft.fingerprint}" if draft.fingerprint else draft.rule_id

    return Finding(
        finding_id=finding_id,
        rule_id=draft.rule_id,
        title=draft.title,
        description=draft.message,
        category=_infer_category_from_draft(draft),
        severity=normalize_severity_for_domain(draft.severity),
        confidence=normalize_confidence_for_domain(draft.confidence),
        status="Confirmed",
        evidence=[evidence_item],
        origin_component=origin_component,
        origin_dimension=origin_dimension,
        evidence_nature="observed_fact",
    )


def convert_drafts_to_findings(
    drafts: Sequence[RuleFindingDraft],
    origin_component: str = "hexagonal_rule_engine",
    origin_dimension: str = "core",
    workspace_root: Path | None = None,
) -> list[Finding]:
    """Convert a sequence of RuleFindingDraft objects into Finding entities preserving order."""
    return [
        convert_draft_to_finding(
            draft,
            origin_component=origin_component,
            origin_dimension=origin_dimension,
            workspace_root=workspace_root,
        )
        for draft in drafts
    ]
'''

E2E_INTEGRATION_TEST_CODE = r'''"""End-to-end integration tests for Hexagonal rules and SARIF 2.1.0 inside `run_audit_pipeline`."""

from __future__ import annotations

import json
from pathlib import Path

from hermitcore.config import AuditConfig
from hermitcore.pipeline import run_audit_pipeline
from hermitcore.validator import validate_audit_directory
from tests.fixtures.workspace_harness import SyntheticWorkspaceBuilder


def test_full_pipeline_executes_hexagonal_rules_honors_suppressions_and_writes_sarif(
    tmp_path: Path,
) -> None:
    """Verify `run_audit_pipeline` runs Hexagonal rules, applies inline suppressions, and exports SARIF."""
    workspace = (
        SyntheticWorkspaceBuilder(tmp_path / "legacy_cpp_repo")
        .add_utf8_file(
            "include/unprotected.h",
            '#include "win32\\legacy_defs.h"\nstruct RawPacket { int code; };\n',
        )
        .add_utf8_file(
            "src/legacy_service.cpp",
            (
                "#include <memory>\n"
                "#include <cstdio>\n"
                "void process_payload(const char* input) {\n"
                "    std::auto_ptr<int> owner(new int(10));\n"
                "    char buffer[32];\n"
                "    strcpy(buffer, input);\n"
                "    // hermitcore-ignore-next-line: CWE-134\n"
                "    printf(input);\n"
                "}\n"
            ),
        )
        .build()
    )
    output_parent = tmp_path / "audit_outputs"

    result, run_dir = run_audit_pipeline(workspace, output_parent, AuditConfig())

    active_rule_ids = {finding.rule_id for finding in result.findings}
    assert "INC-BACKSLASH-SEPARATOR" in active_rule_ids
    assert "INC-MISSING-GUARD" in active_rule_ids
    assert "CPP-AUTO-PTR" in active_rule_ids
    assert "CWE-120" in active_rule_ids
    assert "CWE-134" not in active_rule_ids

    section_ids = {sec.component_id for sec in result.component_sections}
    assert "core.hexagonal_rules" in section_ids

    sarif_file = run_dir / "sarif" / "hermitcore_report.sarif"
    assert sarif_file.exists()
    sarif_payload = json.loads(sarif_file.read_text(encoding="utf-8"))
    assert sarif_payload["version"] == "2.1.0"
    sarif_rules = {entry["ruleId"] for entry in sarif_payload["runs"][0]["results"]}
    assert {"INC-BACKSLASH-SEPARATOR", "INC-MISSING-GUARD", "CPP-AUTO-PTR", "CWE-120"}.issubset(sarif_rules)

    is_valid, errors = validate_audit_directory(run_dir)
    assert is_valid, f"Audit directory validation failed: {errors}"
'''


def _patch_hexagonal_stage() -> None:
    target = PROJECT_ROOT / "src" / "hermitcore" / "application" / "hexagonal_audit_stage.py"
    source = target.read_text(encoding="utf-8")
    old_call = "domain_findings = tuple(convert_drafts_to_findings(engine_report.findings))"
    new_call = (
        "domain_findings = tuple(\n"
        "            convert_drafts_to_findings(engine_report.findings, workspace_root=resolved_root)\n"
        "        )"
    )
    if new_call not in source:
        if old_call not in source:
            raise RuntimeError("Could not locate convert_drafts_to_findings call in hexagonal_audit_stage.py")
        source = source.replace(old_call, new_call, 1)
        target.write_text(source, encoding="utf-8")
        print(f"Patched -> {target.relative_to(PROJECT_ROOT)}")


def _patch_orchestrator() -> None:
    target = PROJECT_ROOT / "src" / "hermitcore" / "analyzers" / "orchestrator.py"
    source = target.read_text(encoding="utf-8")
    old_cfg = (
        "    hex_stage_cfg = HexagonalAuditStageConfig(\n"
        "        target_standard=getattr(config, 'target_standard', 'c++17') or 'c++17',\n"
        "        enable_ast_parsing=False,\n"
        "    )"
    )
    new_cfg = (
        "    # Execute non-overlapping Hexagonal rules alongside legacy stages 1-4c (Strangler Fig coexistence)\n"
        "    hex_stage_cfg = HexagonalAuditStageConfig(\n"
        "        target_standard=getattr(config, 'target_standard', 'c++17') or 'c++17',\n"
        '        enabled_rule_ids=frozenset({"INC-MISSING-GUARD"}),\n'
        "        enable_ast_parsing=False,\n"
        "    )"
    )
    if new_cfg not in source:
        if old_cfg not in source:
            raise RuntimeError("Could not locate hex_stage_cfg block in orchestrator.py")
        source = source.replace(old_cfg, new_cfg, 1)
        target.write_text(source, encoding="utf-8")
        print(f"Patched -> {target.relative_to(PROJECT_ROOT)}")


def _patch_bridge_test() -> None:
    target = PROJECT_ROOT / "tests" / "unit" / "test_tdd_hexagonal_consolidator_bridge.py"
    source = target.read_text(encoding="utf-8")
    old_override = '"CWE-120": RuleOverride(enabled=True, severity="Critical"),'
    new_override = '"CWE-120": RuleOverride(enabled=True, severity_override="Critical"),'
    if new_override not in source:
        if old_override not in source:
            raise RuntimeError("Could not locate RuleOverride snippet in test_tdd_hexagonal_consolidator_bridge.py")
        source = source.replace(old_override, new_override, 1)
        target.write_text(source, encoding="utf-8")
        print(f"Patched -> {target.relative_to(PROJECT_ROOT)}")


def main() -> None:
    adapter_path = PROJECT_ROOT / "src" / "hermitcore" / "core" / "finding_draft_adapter.py"
    adapter_path.write_text(FINDING_DRAFT_ADAPTER_CODE, encoding="utf-8")
    print(f"Updated -> {adapter_path.relative_to(PROJECT_ROOT)}")

    _patch_hexagonal_stage()
    _patch_orchestrator()
    _patch_bridge_test()

    e2e_path = PROJECT_ROOT / "tests" / "integration" / "test_hexagonal_pipeline_and_sarif_e2e.py"
    e2e_path.write_text(E2E_INTEGRATION_TEST_CODE, encoding="utf-8")
    print(f"Updated -> {e2e_path.relative_to(PROJECT_ROOT)}")


if __name__ == "__main__":
    main()