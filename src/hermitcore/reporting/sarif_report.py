"""SARIF 2.1.0 report renderer and writer for CI/CD and IDE interoperability.

Produces deterministic Static Analysis Results Interchange Format (SARIF v2.1.0)
documents from Hermitcore AuditResult models using only the Python standard library.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from hermitcore.models.audit import AuditResult
from hermitcore.models.finding import Finding
from hermitcore.util.safe_paths import atomic_write_text, validate_output_outside_roots

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

_SEVERITY_TO_SARIF_LEVEL: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "informational": "note",
    "info": "note",
}


def _map_severity_to_sarif_level(severity: str) -> str:
    return _SEVERITY_TO_SARIF_LEVEL.get(severity.strip().lower(), "warning")


def _extract_fingerprint_hash(finding: Finding) -> str:
    if ":" in finding.finding_id:
        return finding.finding_id.split(":", maxsplit=1)[1]
    return finding.finding_id


def _build_sarif_result_entry(finding: Finding) -> dict[str, Any]:
    locations: list[dict[str, Any]] = []
    for ev in finding.evidence:
        rel_uri = ev.path.replace("\\", "/")
        start_line = max(1, ev.line_start) if ev.line_start is not None else 1
        region: dict[str, Any] = {"startLine": start_line}
        if ev.line_end is not None and ev.line_end >= start_line:
            region["endLine"] = ev.line_end
        if ev.snippet:
            region["snippet"] = {"text": ev.snippet}
        locations.append(
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": rel_uri},
                    "region": region,
                }
            }
        )

    entry: dict[str, Any] = {
        "ruleId": finding.rule_id,
        "level": _map_severity_to_sarif_level(finding.severity),
        "message": {"text": finding.description or finding.title},
        "locations": locations,
        "properties": {
            "category": finding.category,
            "severity": finding.severity,
            "confidence": finding.confidence,
            "status": finding.status,
            "originComponent": finding.origin_component,
        },
    }
    fingerprint_hash = _extract_fingerprint_hash(finding)
    if fingerprint_hash:
        entry["partialFingerprints"] = {"primaryLocationLineHash": fingerprint_hash}
    return entry


def build_sarif_payload(audit_result: AuditResult, tool_version: str = "0.2.0") -> dict[str, Any]:
    """Convert an AuditResult into a deterministic SARIF 2.1.0 dictionary."""
    sorted_findings = sorted(
        audit_result.findings,
        key=lambda f: (
            f.evidence[0].path.replace("\\", "/") if f.evidence else "",
            (f.evidence[0].line_start or 0) if f.evidence else 0,
            f.rule_id,
            f.finding_id,
        ),
    )

    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in sorted_findings:
        if finding.rule_id not in rules_by_id:
            rules_by_id[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "defaultConfiguration": {
                    "level": _map_severity_to_sarif_level(finding.severity)
                },
            }
        results.append(_build_sarif_result_entry(finding))

    ordered_rules = [rules_by_id[rule_id] for rule_id in sorted(rules_by_id)]

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Hermitcore",
                        "version": tool_version,
                        "informationUri": "https://github.com/hermitcore/hermitcore",
                        "rules": ordered_rules,
                    }
                },
                "results": results,
            }
        ],
    }


def render_sarif_json(audit_result: AuditResult, tool_version: str = "0.2.0") -> str:
    """Serialize an AuditResult to a deterministic, formatted SARIF 2.1.0 JSON string."""
    payload = build_sarif_payload(audit_result, tool_version=tool_version)
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def write_sarif_report(
    audit_result: AuditResult,
    output_dir: Path,
    authorized_roots: list[Path],
    tool_version: str = "0.2.0",
) -> Path:
    """Safely write `hermitcore_report.sarif` outside audited source roots."""
    validate_output_outside_roots(output_dir, authorized_roots)
    rendered_json = render_sarif_json(audit_result, tool_version=tool_version)
    return atomic_write_text(output_dir, "hermitcore_report.sarif", rendered_json, authorized_roots)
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
