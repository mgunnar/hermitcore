"""JSON report emitters (metadata, coverage, ruleset_version, inventory.json, findings.json)."""

from __future__ import annotations

import json
from pathlib import Path

from hermitcore.config import AuditConfig
from hermitcore.models.audit import AuditResult
from hermitcore.rules import LoadedCatalog
from hermitcore.util.safe_paths import atomic_write_text


def write_json_reports(
    run_dir: Path,
    audited_roots: list[Path],
    config: AuditConfig,
    catalog: LoadedCatalog,
    result: AuditResult,
) -> None:
    """Write all canonical JSON outputs atomically outside the audited roots."""
    atomic_write_text(
        run_dir,
        "metadata/audit_metadata.json",
        json.dumps(result.metadata.to_dict(), indent=2, ensure_ascii=False) + "\n",
        audited_roots,
    )

    coverage_payload = result.coverage.to_dict()
    coverage_payload["excluded_dirs_configured"] = config.excluded_dirs
    coverage_payload["excluded_globs_configured"] = config.excluded_globs
    coverage_payload["excluded_entries"] = [e.to_dict() for e in result.excluded_entries]
    atomic_write_text(
        run_dir,
        "metadata/coverage.json",
        json.dumps(coverage_payload, indent=2, ensure_ascii=False) + "\n",
        audited_roots,
    )

    ruleset_payload = {
        "catalog_version": catalog.catalog_version,
        "schema_version": catalog.schema_version,
        "knowledge_base_version": catalog.knowledge_base_version,
        "rules": [
            {
                "rule_id": r.rule_id,
                "title": r.title,
                "category": r.category,
                "effective_severity": r.effective_severity,
                "default_confidence": r.default_confidence,
                "enabled": r.enabled,
                "override_justification": r.override_justification,
                "validation_status": r.validation_status,
            }
            for r in catalog.rules.values()
        ],
    }
    atomic_write_text(
        run_dir,
        "metadata/ruleset_version.json",
        json.dumps(ruleset_payload, indent=2, ensure_ascii=False) + "\n",
        audited_roots,
    )

    inventory_payload = {
        "audit_id": result.metadata.audit_id,
        "solutions": [s.to_dict() for s in result.solutions],
        "projects": [p.to_dict() for p in result.projects],
        "files": [f.to_dict() for f in result.discovered_files],
        "graph_nodes": [n.to_dict() for n in result.graph_nodes],
        "dependencies": [e.to_dict() for e in result.dependency_edges],
        "impact_by_node": {k: v.to_dict() for k, v in result.impact_by_node.items()},
        "graph_cycles": result.graph_cycles,
        "include_cycles": result.include_cycles,
        "unresolved_references": [u.to_dict() for u in result.unresolved_references],
        "binaries": [b.to_dict() for b in result.binaries],
        "boost": {
            "version_status": result.boost_version_status,
            "detected_versions": result.boost_detected_versions,
            "informed_version": config.informed_boost_version,
            "components": [c.to_dict() for c in result.boost_components],
        },
        "codejock": result.codejock_usage.to_dict(),
        "third_party_dependencies": [t.to_dict() for t in result.third_party_dependencies],
        "windows_api_summary": result.windows_api_summary,
        "arch_compatibility_matrix": [m.to_dict() for m in result.arch_compatibility_matrix],
        "roadmap_tasks": [t.to_dict() for t in result.roadmap_tasks],
        "unresolved_questions": [q.to_dict() for q in result.unresolved_questions],
        "active_components": result.active_components,
        "component_sections": [s.to_dict() for s in result.component_sections],
    }
    atomic_write_text(
        run_dir,
        "inventory/inventory.json",
        json.dumps(inventory_payload, indent=2, ensure_ascii=False) + "\n",
        audited_roots,
    )

    severity_counts: dict[str, int] = {}
    confidence_counts: dict[str, int] = {}
    status_counts: dict[str, int] = {}
    for f in result.findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
        confidence_counts[f.confidence] = confidence_counts.get(f.confidence, 0) + 1
        status_counts[f.status] = status_counts.get(f.status, 0) + 1

    findings_payload = {
        "audit_id": result.metadata.audit_id,
        "findings_count": len(result.findings),
        "by_severity": severity_counts,
        "by_confidence": confidence_counts,
        "by_status": status_counts,
        "findings": [f.to_dict() for f in result.findings],
    }
    atomic_write_text(
        run_dir,
        "findings/findings.json",
        json.dumps(findings_payload, indent=2, ensure_ascii=False) + "\n",
        audited_roots,
    )
