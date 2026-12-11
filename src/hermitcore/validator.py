"""Audit output validator for `hermitcore validate <AUDIT_DIR>`."""

from __future__ import annotations

import json
from pathlib import Path

REQUIRED_AUDIT_FILES: tuple[str, ...] = (
    "00_executive_summary.md",
    "01_coverage_and_limitations.md",
    "02_solution_inventory.md",
    "03_project_inventory.md",
    "04_dependency_graph.md",
    "05_build_configuration_analysis.md",
    "06_cpp_compatibility.md",
    "07_boost_analysis.md",
    "08_codejock_analysis.md",
    "09_binary_and_x64_analysis.md",
    "10_risk_assessment.md",
    "11_migration_roadmap.md",
    "12_unresolved_questions.md",
    "instructions/phase_00_baseline.md",
    "instructions/phase_01_inventory_review.md",
    "instructions/phase_02_vs2022_transition.md",
    "instructions/phase_03_dependencies.md",
    "instructions/phase_04_cpp_modernization.md",
    "instructions/phase_05_x64.md",
    "instructions/phase_06_validation.md",
    "inventory/inventory.json",
    "inventory/solutions.csv",
    "inventory/projects.csv",
    "inventory/files.csv",
    "inventory/dependencies.csv",
    "inventory/unresolved_references.csv",
    "graph/dependency_graph.dot",
    "graph/dependency_graph.mmd",
    "findings/findings.json",
    "findings/findings.csv",
    "metadata/audit_metadata.json",
    "metadata/coverage.json",
    "metadata/ruleset_version.json",
)


def validate_audit_directory(audit_dir: Path) -> tuple[bool, list[str]]:
    """Validate structure and canonical JSON contracts of a generated audit directory."""
    errors: list[str] = []
    if not audit_dir.exists() or not audit_dir.is_dir():
        return False, [f"Audit directory does not exist: {audit_dir}"]

    for rel in REQUIRED_AUDIT_FILES:
        fpath = audit_dir / rel
        if not fpath.exists() or not fpath.is_file():
            errors.append(f"Missing required artifact: {rel}")

    json_checks: dict[str, tuple[str, ...]] = {
        "metadata/audit_metadata.json": ("audit_id", "tool_name", "tool_version", "root_path"),
        "metadata/coverage.json": ("total_files_discovered", "files_analyzed", "solutions_total", "projects_total"),
        "metadata/ruleset_version.json": ("catalog_version", "knowledge_base_version", "rules"),
        "inventory/inventory.json": ("solutions", "projects", "files", "dependencies"),
        "findings/findings.json": ("findings_count", "findings"),
    }

    for rel, required_keys in json_checks.items():
        fpath = audit_dir / rel
        if not fpath.exists():
            continue
        try:
            payload = json.loads(fpath.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"Invalid JSON in {rel}: {exc}")
            continue
        if not isinstance(payload, dict):
            errors.append(f"Expected JSON object in {rel}")
            continue
        for key in required_keys:
            if key not in payload:
                errors.append(f"Missing required key '{key}' in {rel}")

    findings_path = audit_dir / "findings/findings.json"
    if findings_path.exists():
        try:
            f_payload = json.loads(findings_path.read_text(encoding="utf-8"))
            for idx, item in enumerate(f_payload.get("findings", [])):
                for req_field in (
                    "finding_id",
                    "rule_id",
                    "title",
                    "severity",
                    "confidence",
                    "status",
                    "evidence",
                ):
                    if req_field not in item:
                        errors.append(f"Finding #{idx} missing field '{req_field}'")
                if not item.get("evidence") and item.get("confidence") == "High":
                    errors.append(
                        f"Finding {item.get('finding_id')} violates evidence invariant: empty evidence with High confidence"
                    )
        except Exception:
            pass


    sarif_path = audit_dir / "sarif/hermitcore_report.sarif"
    if sarif_path.exists():
        try:
            sarif_payload = json.loads(sarif_path.read_text(encoding="utf-8"))
            if not isinstance(sarif_payload, dict) or sarif_payload.get("version") != "2.1.0":
                errors.append("Invalid SARIF version in sarif/hermitcore_report.sarif")
            elif not isinstance(sarif_payload.get("runs"), list) or not sarif_payload["runs"]:
                errors.append("Missing runs array in sarif/hermitcore_report.sarif")
        except Exception as exc:
            errors.append(f"Invalid JSON in sarif/hermitcore_report.sarif: {exc}")

    return len(errors) == 0, errors
