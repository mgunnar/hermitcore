"""Align CWE rule IDs and inline suppression target in the full pipeline E2E test.

Updates:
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
                "    // hermitcore-ignore-next-line: SEC-CWE134-FORMAT-STRING\n"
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
    assert "SEC-CWE120-UNBOUNDED-COPY" in active_rule_ids
    assert "SEC-CWE134-FORMAT-STRING" not in active_rule_ids

    section_ids = {sec.component_id for sec in result.component_sections}
    assert "core.hexagonal_rules" in section_ids

    sarif_file = run_dir / "sarif" / "hermitcore_report.sarif"
    assert sarif_file.exists()
    sarif_payload = json.loads(sarif_file.read_text(encoding="utf-8"))
    assert sarif_payload["version"] == "2.1.0"
    sarif_rules = {entry["ruleId"] for entry in sarif_payload["runs"][0]["results"]}
    assert {
        "INC-BACKSLASH-SEPARATOR",
        "INC-MISSING-GUARD",
        "CPP-AUTO-PTR",
        "SEC-CWE120-UNBOUNDED-COPY",
    }.issubset(sarif_rules)
    assert "SEC-CWE134-FORMAT-STRING" not in sarif_rules

    is_valid, errors = validate_audit_directory(run_dir)
    assert is_valid, f"Audit directory validation failed: {errors}"
'''


def main() -> None:
    target = PROJECT_ROOT / "tests" / "integration" / "test_hexagonal_pipeline_and_sarif_e2e.py"
    target.write_text(E2E_INTEGRATION_TEST_CODE, encoding="utf-8")
    print(f"Updated -> {target.relative_to(PROJECT_ROOT)}")


if __name__ == "__main__":
    main()