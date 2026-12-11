"""Wire HexagonalStaticAuditStage and SARIF 2.1.0 export into the main audit pipeline.

Updates:
- src/hermitcore/analyzers/orchestrator.py
- src/hermitcore/reporting/writer.py
- src/hermitcore/validator.py

Creates:
- tests/integration/test_hexagonal_pipeline_and_sarif_e2e.py
"""

from __future__ import annotations

from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]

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
                "    // hermitcore-ignore: CWE-134\n"
                "    printf(input);\n"
                "}\n"
            ),
        )
        .build()
    )
    output_parent = tmp_path / "audit_outputs"

    result, run_dir = run_audit_pipeline(workspace, output_parent, AuditConfig())

    active_rule_ids = {finding.rule_id for finding in result.findings}
    assert "INC-BACKSLASH-PATH" in active_rule_ids
    assert "INC-MISSING-GUARD" in active_rule_ids
    assert "CPP98-AUTO-PTR" in active_rule_ids
    assert "CWE-120" in active_rule_ids
    # Suppressed inline via `hermitcore-ignore: CWE-134`
    assert "CWE-134" not in active_rule_ids

    section_ids = {sec.component_id for sec in result.component_sections}
    assert "core.hexagonal_rules" in section_ids

    sarif_file = run_dir / "sarif" / "hermitcore_report.sarif"
    assert sarif_file.exists()
    sarif_payload = json.loads(sarif_file.read_text(encoding="utf-8"))
    assert sarif_payload["version"] == "2.1.0"
    sarif_rules = {entry["ruleId"] for entry in sarif_payload["runs"][0]["results"]}
    assert {"INC-BACKSLASH-PATH", "INC-MISSING-GUARD", "CPP98-AUTO-PTR", "CWE-120"}.issubset(sarif_rules)

    is_valid, errors = validate_audit_directory(run_dir)
    assert is_valid, f"Audit directory validation failed: {errors}"
'''


def _replace_once(source: str, old_block: str, new_block: str, label: str) -> str:
    if new_block in source:
        return source
    if old_block not in source:
        raise RuntimeError(f"Anchor not found while patching {label}")
    return source.replace(old_block, new_block, 1)


def _patch_orchestrator() -> None:
    target = PROJECT_ROOT / "src" / "hermitcore" / "analyzers" / "orchestrator.py"
    source = target.read_text(encoding="utf-8")

    source = _replace_once(
        source,
        "from hermitcore.analyzers.translation_unit import build_translation_unit_contexts\n",
        (
            "from hermitcore.analyzers.translation_unit import build_translation_unit_contexts\n"
            "from hermitcore.application.hexagonal_audit_stage import HexagonalAuditStageConfig\n"
            "from hermitcore.application.hexagonal_consolidator_bridge import (\n"
            "    execute_and_consolidate_hexagonal_stage,\n"
            ")\n"
        ),
        "orchestrator imports",
    )

    source = _replace_once(
        source,
        "from hermitcore.models.audit import AuditResult\n",
        "from hermitcore.models.audit import AuditResult, ComponentSection\n",
        "orchestrator ComponentSection import",
    )

    old_wave3_block = (
        "    # 4c. Wave 3: Code Quality (AST complexity) & Offline Security (CWE) Analysis (reuses cached AST models)\n"
        "    if c_art.scanned_files:\n"
        '        _prog("quality_security", "Auditando complexidade (AST) e padrões de segurança CWE...", 0.68)\n'
        "        run_code_quality_analysis(context, consolidator, c_art)\n"
        "        run_security_cwe_analysis(context, consolidator, c_art)\n"
    )
    new_wave3_block = old_wave3_block + (
        "\n"
        "    # 4d. Hexagonal Decoupled Rule Engine (normalized source units + deterministic parallel rules)\n"
        "    discovered_rel_paths = [df.relative_path for df in result.discovered_files] if result.discovered_files else None\n"
        "    hex_stage_cfg = HexagonalAuditStageConfig(\n"
        "        target_standard=getattr(config, 'target_standard', 'c++17') or 'c++17',\n"
        "        enable_ast_parsing=False,\n"
        "    )\n"
        "    _hex_outcome, hex_summary = execute_and_consolidate_hexagonal_stage(\n"
        "        workspace_root=root,\n"
        "        consolidator=consolidator,\n"
        "        config=hex_stage_cfg,\n"
        "        candidate_relative_paths=discovered_rel_paths,\n"
        "    )\n"
        "    consolidator.add_section(\n"
        "        ComponentSection(\n"
        '            component_id="core.hexagonal_rules",\n'
        '            dimension="core",\n'
        '            display_name="Hexagonal Decoupled Rule Engine",\n'
        "            summary=(\n"
        '                f"Evaluated {hex_summary.evaluated_units} normalized unit(s); "\n'
        '                f"consolidated {hex_summary.accepted_findings} finding(s)."\n'
        "            ),\n"
        "            detected=hex_summary.accepted_findings > 0,\n"
        "            metrics={\n"
        '                "evaluated_units": hex_summary.evaluated_units,\n'
        '                "accepted_findings": hex_summary.accepted_findings,\n'
        '                "cache_hits": hex_summary.cache_hits,\n'
        '                "cache_misses": hex_summary.cache_misses,\n'
        '                "diagnostics_count": hex_summary.diagnostics_count,\n'
        "            },\n"
        "        )\n"
        "    )\n"
    )
    source = _replace_once(source, old_wave3_block, new_wave3_block, "orchestrator hexagonal stage")
    target.write_text(source, encoding="utf-8")
    print(f"Patched -> {target.relative_to(PROJECT_ROOT)}")


def _patch_writer() -> None:
    target = PROJECT_ROOT / "src" / "hermitcore" / "reporting" / "writer.py"
    source = target.read_text(encoding="utf-8")

    source = _replace_once(
        source,
        "from hermitcore.reporting.patch_suggestions import write_suggested_patches\n",
        (
            "from hermitcore.application.hexagonal_consolidator_bridge import (\n"
            "    export_audit_result_to_sarif,\n"
            ")\n"
            "from hermitcore.reporting.patch_suggestions import write_suggested_patches\n"
        ),
        "writer sarif import",
    )

    old_json_block = "    write_json_reports(run_dir, audited_roots, config, catalog, result)\n"
    new_json_block = old_json_block + (
        "    try:\n"
        "        sarif_path = export_audit_result_to_sarif(\n"
        "            audit_result=result,\n"
        "            run_dir=run_dir,\n"
        "            audited_roots=audited_roots,\n"
        '            tool_version=result.metadata.tool_version or "0.2.0",\n'
        "        )\n"
        '        logger.debug("Exported SARIF 2.1.0 report to %s", sarif_path)\n'
        "    except Exception as exc:\n"
        '        logger.warning("Could not write hermitcore_report.sarif: %s", exc)\n'
    )
    source = _replace_once(source, old_json_block, new_json_block, "writer sarif export call")
    target.write_text(source, encoding="utf-8")
    print(f"Patched -> {target.relative_to(PROJECT_ROOT)}")


def _patch_validator() -> None:
    target = PROJECT_ROOT / "src" / "hermitcore" / "validator.py"
    source = target.read_text(encoding="utf-8")

    sarif_validation_snippet = (
        '\n    sarif_path = audit_dir / "sarif/hermitcore_report.sarif"\n'
        "    if sarif_path.exists():\n"
        "        try:\n"
        '            sarif_payload = json.loads(sarif_path.read_text(encoding="utf-8"))\n'
        '            if not isinstance(sarif_payload, dict) or sarif_payload.get("version") != "2.1.0":\n'
        '                errors.append("Invalid SARIF version in sarif/hermitcore_report.sarif")\n'
        '            elif not isinstance(sarif_payload.get("runs"), list) or not sarif_payload["runs"]:\n'
        '                errors.append("Missing runs array in sarif/hermitcore_report.sarif")\n'
        "        except Exception as exc:\n"
        '            errors.append(f"Invalid JSON in sarif/hermitcore_report.sarif: {exc}")\n'
    )

    if "sarif/hermitcore_report.sarif" not in source:
        return_anchor = "    return len(errors) == 0, errors\n"
        if return_anchor not in source:
            raise RuntimeError("Could not locate return statement in validator.py")
        source = source.replace(return_anchor, sarif_validation_snippet + "\n" + return_anchor, 1)
        target.write_text(source, encoding="utf-8")
        print(f"Patched -> {target.relative_to(PROJECT_ROOT)}")


def main() -> None:
    _patch_orchestrator()
    _patch_writer()
    _patch_validator()

    e2e_test = PROJECT_ROOT / "tests" / "integration" / "test_hexagonal_pipeline_and_sarif_e2e.py"
    e2e_test.write_text(E2E_INTEGRATION_TEST_CODE, encoding="utf-8")
    print(f"Wrote -> {e2e_test.relative_to(PROJECT_ROOT)}")


if __name__ == "__main__":
    main()